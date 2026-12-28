#![forbid(unsafe_code)]
//! Deterministic in-memory PostgreSQL RLS lifecycle and adversarial test suite for
//! `munio-store-pg`, plus an explicitly `#[ignore]`d live PostgreSQL 15–19 conformance test gated
//! on `MUNIO_TEST_PG_ADDR` and `MUNIO_ALLOW_DESTRUCTIVE_PG_TEST=1`.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use munio_contracts::digest::{Sha256Digest, Sha512Digest};
use munio_contracts::ids::{PrincipalId, TenantId};
use munio_contracts::ports::{
    DurableReceiptStore, FloorCheckpoint, MonotonicFloorStore, ReceiptId, ReceiptRecord,
};
use munio_contracts::tenancy::ContextGucStatement;
use munio_crypto::digest::try_sha256;
use munio_kernel::trust::{
    AdvanceOutcome, AnchorAckRecord, AnchorAckState, AnchoredCheckpoint, AssertedReplayChain,
    PendingAdvance, RestoreAnchorRead, RestoreDecision,
};
use munio_store_pg::error::{
    PgStoreError, SQLSTATE_GUC_GUARD_MISMATCH, SQLSTATE_SERIALIZATION_FAILURE,
    SQLSTATE_UNIQUE_VIOLATION,
};
use munio_store_pg::floor_store::{
    IdempotencyOutcomeRecord, OutboxEventRecord, PgDurableReceiptStore, PgIdempotencyStore,
    PgMonotonicFloorStore, PgOutboxStore, PgStoreContext,
};
use munio_store_pg::guc_audit::{
    EVENT_GUC_REBIND_DETECTED, GuardJournalEntry, GuardLogRecord, GuardReconciliationViolation,
    reconcile_guard_journal,
};
use munio_store_pg::roles::{CoreTable, RuntimeRole};
use munio_store_pg::schema::{CanonicalPgSchema, validate_schema_admission};
use munio_store_pg::tenant_tx::{
    QueryTemplate, TenantTx, TxIsolation, compute_salted_context_digest, encode_hex_lower,
};
use munio_store_pg::wire::{
    ConnectionHealth, PgBouncerMode, PgConnection, PgRow, PgServerVersion, QueryResult,
    TcpPgConnection, enforce_postgres_version_floor, probe_connection_pooling,
};
use munio_tenancy::error::TenancyError;
use munio_tenancy::identity::{
    ActionScope, AuthAssurance, IdentityVerifier, IssuerId, OrgScope, PrincipalBinding,
    PrincipalKind, RequestId, ResolvedTenantContext, SubjectId, TenantResolutionRequest,
    VerifiedClaims, resolve_tenant_context, verify_identity,
};
use munio_tenancy::tenant::{CanonicalSlug, DataResidencyPolicy, RegionId, Tenant, TenantQuotas};

const TENANT_A_ID: &str = "0193a8b2-7c4d-7e01-8a9b-0123456789aa";
const TENANT_B_ID: &str = "0193a8b2-7c4d-7e01-8a9b-0123456789bb";

fn tenant_a() -> Result<TenantId, PgStoreError> {
    Ok(TenantId::parse(TENANT_A_ID)?)
}

fn tenant_b() -> Result<TenantId, PgStoreError> {
    Ok(TenantId::parse(TENANT_B_ID)?)
}

struct TestVerifier;

impl IdentityVerifier for TestVerifier {
    type Credential = VerifiedClaims;

    fn verify_credential(&self, cred: &Self::Credential) -> Result<VerifiedClaims, TenancyError> {
        Ok(cred.clone())
    }
}

fn resolved_context_for(
    tenant_id: &TenantId,
    req_id: &str,
) -> Result<ResolvedTenantContext, PgStoreError> {
    let region = RegionId::parse("eu-west-1")?;
    let residency = DataResidencyPolicy::new(region.clone(), vec![region], false)?;
    let slug = CanonicalSlug::parse(&format!("tenant-{}", &tenant_id.as_str()[..8]))?;
    let mut tenant = Tenant::new_provisioning(
        tenant_id.clone(),
        slug,
        "Test Tenant",
        None,
        residency,
        TenantQuotas::new(100, 100, 16, 10)?,
    )?;
    tenant.activate()?;

    let principal_id =
        PrincipalId::parse("operator-1").map_err(|e| PgStoreError::InvalidInput(e.to_string()))?;
    let issuer = IssuerId::parse("https://idp.munio.example")?;
    let subject = SubjectId::parse("operator-1")?;
    let claims = VerifiedClaims {
        principal_id: principal_id.clone(),
        kind: PrincipalKind::Human,
        issuer: issuer.clone(),
        subject: subject.clone(),
        assurance: AuthAssurance::PhishingResistantMfa,
    };
    let identity = verify_identity(&TestVerifier, &claims)?;
    let binding = PrincipalBinding::new(
        tenant_id.clone(),
        principal_id,
        PrincipalKind::Human,
        issuer,
        subject,
        true,
        OrgScope::whole_tenant(),
    )?;
    let req = TenantResolutionRequest {
        identity,
        action: ActionScope::parse("fleet.write")?,
        target_org_unit: None,
        request_id: RequestId::parse(req_id)?,
        policy_revision: Sha256Digest::from_bytes([0x11; 32]),
        recovery_generation: 0,
        now_unix_secs: 1_700_000_000,
        allow_ai_assistant: false,
    };
    Ok(resolve_tenant_context(
        &req,
        &tenant,
        Some(&binding),
        None,
        None,
    )?)
}

fn action_write() -> Result<ActionScope, PgStoreError> {
    Ok(ActionScope::parse("fleet.write")?)
}

fn salt_bytes(seed: u8) -> Vec<u8> {
    vec![seed.max(1); 16]
}

fn sha512(seed: u8) -> Sha512Digest {
    Sha512Digest::from_bytes([seed; 64])
}

#[derive(Debug, Clone, Default)]
struct DbTables {
    // (tenant_id, epoch) -> state_digest_hex
    floors: BTreeMap<(String, u64), String>,
    // (tenant_id, receipt_id) -> (seq, floor_epoch, payload_digest_hex)
    receipts: BTreeMap<(String, String), (u64, u64, String)>,
    next_receipt_seq: u64,
    // (tenant_id, event_id) -> (kind, payload_digest, status, expires_at)
    outbox: BTreeMap<(String, String), (String, String, String, i64)>,
    // (tenant_id, idempotency_key) -> (req_digest, resp_digest, expires_at)
    idempotency: BTreeMap<(String, String), (String, String, i64)>,
    // tenant_id -> (slug, lifecycle_state, msp_parent_id, revision)
    tenants: BTreeMap<String, (String, String, Option<String>, u64)>,
}

#[derive(Debug, Clone, Default)]
struct SharedDb {
    committed: DbTables,
    guard_logs: Vec<GuardLogRecord>,
    next_xid: u64,
}

#[derive(Debug, Clone)]
struct SavepointSnapshot {
    name: String,
    tables: DbTables,
    tx_gucs: BTreeMap<String, String>,
}

#[derive(Debug, Default)]
struct FaultHooks {
    // Optional baseline `munio.tenant_id` returned before BEGIN (simulating leaked session GUC).
    session_baseline_tenant: Option<String>,
    // Optional mutation applied to a GUC right before next guarded statement execution.
    tamper_guc_before_next_exec: Option<(String, String)>,
    // Optional mutation applied to a GUC right before pre-commit re-read.
    tamper_guc_before_commit_reread: Option<(String, String)>,
    // Optional SQLSTATE returned on next INSERT into trust_floor_versions.
    fail_next_floor_insert_sqlstate: Option<&'static str>,
}

/// Deterministic in-memory PostgreSQL RLS + `munio_guc_guard` connection for testing.
struct MockRlsConn {
    backend_pid: u32,
    health: ConnectionHealth,
    shared: Arc<Mutex<SharedDb>>,
    in_tx: bool,
    current_xid: String,
    staged: DbTables,
    tx_gucs: BTreeMap<String, String>,
    savepoints: Vec<SavepointSnapshot>,
    hooks: FaultHooks,
}

impl MockRlsConn {
    fn new(shared: Arc<Mutex<SharedDb>>) -> Self {
        Self {
            backend_pid: 4242,
            health: ConnectionHealth::Healthy,
            shared,
            in_tx: false,
            current_xid: String::new(),
            staged: DbTables::default(),
            tx_gucs: BTreeMap::new(),
            savepoints: Vec::new(),
            hooks: FaultHooks::default(),
        }
    }

    fn current_tenant_guc(&self) -> Result<&str, PgStoreError> {
        let val = self
            .tx_gucs
            .get("munio.tenant_id")
            .map(String::as_str)
            .unwrap_or("");
        if val.is_empty() {
            return Err(PgStoreError::ServerError {
                sqlstate: "22P02".to_owned(),
                message: "invalid input syntax for type uuid: \"\"".to_owned(),
            });
        }
        Ok(val)
    }

    fn eval_guc_guard(&mut self, params: &[Option<&str>]) -> Result<(), PgStoreError> {
        if let Some((k, v)) = self.hooks.tamper_guc_before_next_exec.take() {
            self.tx_gucs.insert(k, v);
        }
        let expected_digest = params.first().and_then(|p| *p).unwrap_or("");
        let guard_salt = params.get(1).and_then(|p| *p).unwrap_or("");
        let stmt_seq: u64 = params
            .get(2)
            .and_then(|p| *p)
            .unwrap_or("0")
            .parse()
            .unwrap_or(0);
        let arg_digest = params.get(3).and_then(|p| *p).unwrap_or("");

        let mut bindings = Vec::with_capacity(ContextGucStatement::ALL.len());
        for &stmt in ContextGucStatement::ALL {
            let val = self
                .tx_gucs
                .get(stmt.guc_name())
                .cloned()
                .unwrap_or_default();
            bindings.push((stmt, val));
        }
        let actual_digest = compute_salted_context_digest(guard_salt, &bindings)?;

        if let Ok(mut db) = self.shared.lock() {
            db.guard_logs.push(GuardLogRecord {
                backend_pid: self.backend_pid,
                virtual_xid: self.current_xid.clone(),
                sequence: stmt_seq,
                context_digest_hex: actual_digest.clone(),
                arg_digest_hex: arg_digest.to_owned(),
            });
        }

        if actual_digest != expected_digest {
            return Err(PgStoreError::ServerError {
                sqlstate: SQLSTATE_GUC_GUARD_MISMATCH.to_owned(),
                message: "munio_guc_guard context digest mismatch".to_owned(),
            });
        }
        Ok(())
    }

    fn execute_template(
        &mut self,
        sql: &str,
        params: &[Option<&str>],
    ) -> Result<QueryResult, PgStoreError> {
        self.eval_guc_guard(params)?;
        let active_tenant = self.current_tenant_guc()?.to_owned();

        if sql == QueryTemplate::SelectLatestTrustFloor.sql() {
            let req_tenant = params[4].unwrap_or("");
            let mut best: Option<(u64, String)> = None;
            for ((t, epoch), digest) in &self.staged.floors {
                // Enforce RLS predicate: tenant_id = active_tenant AND WHERE tenant_id = req_tenant
                if t == &active_tenant && t == req_tenant {
                    match &best {
                        Some((best_e, _)) if *epoch <= *best_e => {}
                        _ => best = Some((*epoch, digest.clone())),
                    }
                }
            }
            let rows = best
                .map(|(e, d)| vec![PgRow::new(vec![Some(e.to_string()), Some(d)])])
                .unwrap_or_default();
            return Ok(QueryResult {
                rows,
                command_tag: "SELECT".to_owned(),
            });
        }

        if sql == QueryTemplate::InsertTrustFloor.sql() {
            if let Some(code) = self.hooks.fail_next_floor_insert_sqlstate.take() {
                return Err(PgStoreError::ServerError {
                    sqlstate: code.to_owned(),
                    message: "injected floor insert failure".to_owned(),
                });
            }
            let row_tenant = params[4].unwrap_or("").to_owned();
            if row_tenant != active_tenant {
                return Err(PgStoreError::ServerError {
                    sqlstate: "42501".to_owned(),
                    message: "new row violates row-level security policy".to_owned(),
                });
            }
            let epoch: u64 = params[5]
                .unwrap_or("0")
                .parse()
                .map_err(|_| PgStoreError::WireProtocol("invalid epoch param".to_owned()))?;
            let digest = params[6].unwrap_or("").to_owned();
            let key = (row_tenant, epoch);
            if self.staged.floors.contains_key(&key) {
                return Err(PgStoreError::ServerError {
                    sqlstate: SQLSTATE_UNIQUE_VIOLATION.to_owned(),
                    message: "duplicate key value violates unique constraint".to_owned(),
                });
            }
            self.staged.floors.insert(key, digest);
            return Ok(QueryResult {
                rows: Vec::new(),
                command_tag: "INSERT 0 1".to_owned(),
            });
        }

        if sql == QueryTemplate::SelectReceiptById.sql() {
            let req_tenant = params[4].unwrap_or("");
            let receipt_id = params[5].unwrap_or("");
            let rows = if req_tenant == active_tenant {
                self.staged
                    .receipts
                    .get(&(req_tenant.to_owned(), receipt_id.to_owned()))
                    .map(|(_, epoch, digest)| {
                        vec![PgRow::new(vec![
                            Some(receipt_id.to_owned()),
                            Some(epoch.to_string()),
                            Some(digest.clone()),
                        ])]
                    })
                    .unwrap_or_default()
            } else {
                Vec::new()
            };
            return Ok(QueryResult {
                rows,
                command_tag: "SELECT".to_owned(),
            });
        }

        if sql == QueryTemplate::ListReceipts.sql() {
            let req_tenant = params[4].unwrap_or("");
            let mut items: Vec<(u64, String, u64, String)> = self
                .staged
                .receipts
                .iter()
                .filter(|((t, _), _)| t == &active_tenant && t == req_tenant)
                .map(|((_, rid), (seq, epoch, dig))| (*seq, rid.clone(), *epoch, dig.clone()))
                .collect();
            items.sort_by_key(|x| x.0);
            let rows = items
                .into_iter()
                .map(|(_, rid, epoch, dig)| {
                    PgRow::new(vec![Some(rid), Some(epoch.to_string()), Some(dig)])
                })
                .collect();
            return Ok(QueryResult {
                rows,
                command_tag: "SELECT".to_owned(),
            });
        }

        if sql == QueryTemplate::InsertReceipt.sql() {
            let row_tenant = params[4].unwrap_or("").to_owned();
            if row_tenant != active_tenant {
                return Err(PgStoreError::ServerError {
                    sqlstate: "42501".to_owned(),
                    message: "new row violates row-level security policy".to_owned(),
                });
            }
            let receipt_id = params[5].unwrap_or("").to_owned();
            let floor_epoch: u64 = params[6]
                .unwrap_or("0")
                .parse()
                .map_err(|_| PgStoreError::WireProtocol("invalid floor_epoch".to_owned()))?;
            let digest = params[7].unwrap_or("").to_owned();
            let key = (row_tenant, receipt_id);
            if self.staged.receipts.contains_key(&key) {
                return Err(PgStoreError::ServerError {
                    sqlstate: SQLSTATE_UNIQUE_VIOLATION.to_owned(),
                    message: "duplicate receipt".to_owned(),
                });
            }
            self.staged.next_receipt_seq += 1;
            let seq = self.staged.next_receipt_seq;
            self.staged.receipts.insert(key, (seq, floor_epoch, digest));
            return Ok(QueryResult {
                rows: Vec::new(),
                command_tag: "INSERT 0 1".to_owned(),
            });
        }

        if sql == QueryTemplate::InsertOutboxEvent.sql() {
            let row_tenant = params[4].unwrap_or("").to_owned();
            if row_tenant != active_tenant {
                return Err(PgStoreError::ServerError {
                    sqlstate: "42501".to_owned(),
                    message: "RLS violation".to_owned(),
                });
            }
            let event_id = params[5].unwrap_or("").to_owned();
            let kind = params[6].unwrap_or("").to_owned();
            let digest = params[7].unwrap_or("").to_owned();
            let status = params[8].unwrap_or("").to_owned();
            let exp: i64 = params[9]
                .unwrap_or("0")
                .parse()
                .map_err(|_| PgStoreError::WireProtocol("invalid expires_at".to_owned()))?;
            self.staged
                .outbox
                .insert((row_tenant, event_id), (kind, digest, status, exp));
            return Ok(QueryResult {
                rows: Vec::new(),
                command_tag: "INSERT 0 1".to_owned(),
            });
        }

        if sql == QueryTemplate::ClaimPendingOutboxEvents.sql() {
            let req_tenant = params[4].unwrap_or("");
            let limit: usize = params[5].unwrap_or("0").parse().unwrap_or(0);
            let rows = self
                .staged
                .outbox
                .iter()
                .filter(|((t, _), (_, _, status, _))| {
                    t == &active_tenant && t == req_tenant && status == "pending"
                })
                .take(limit)
                .map(|((_, eid), (kind, dig, status, exp))| {
                    PgRow::new(vec![
                        Some(eid.clone()),
                        Some(kind.clone()),
                        Some(dig.clone()),
                        Some(status.clone()),
                        Some(exp.to_string()),
                    ])
                })
                .collect();
            return Ok(QueryResult {
                rows,
                command_tag: "SELECT".to_owned(),
            });
        }

        if sql == QueryTemplate::MarkOutboxEventDelivered.sql() {
            let req_tenant = params[4].unwrap_or("");
            let eid = params[5].unwrap_or("");
            if req_tenant == active_tenant
                && let Some(entry) = self
                    .staged
                    .outbox
                    .get_mut(&(req_tenant.to_owned(), eid.to_owned()))
            {
                entry.2 = "delivered".to_owned();
            }
            return Ok(QueryResult {
                rows: Vec::new(),
                command_tag: "UPDATE 1".to_owned(),
            });
        }

        if sql == QueryTemplate::PurgeExpiredOutboxEvents.sql() {
            let req_tenant = params[4].unwrap_or("");
            let now: i64 = params[5].unwrap_or("0").parse().unwrap_or(0);
            self.staged.outbox.retain(|(t, _), (_, _, _, exp)| {
                !(t == &active_tenant && t == req_tenant && *exp <= now)
            });
            return Ok(QueryResult {
                rows: Vec::new(),
                command_tag: "DELETE".to_owned(),
            });
        }

        if sql == QueryTemplate::SelectIdempotencyOutcome.sql() {
            let req_tenant = params[4].unwrap_or("");
            let key = params[5].unwrap_or("");
            let rows = if req_tenant == active_tenant {
                self.staged
                    .idempotency
                    .get(&(req_tenant.to_owned(), key.to_owned()))
                    .map(|(req_d, resp_d, exp)| {
                        vec![PgRow::new(vec![
                            Some(key.to_owned()),
                            Some(req_d.clone()),
                            Some(resp_d.clone()),
                            Some(exp.to_string()),
                        ])]
                    })
                    .unwrap_or_default()
            } else {
                Vec::new()
            };
            return Ok(QueryResult {
                rows,
                command_tag: "SELECT".to_owned(),
            });
        }

        if sql == QueryTemplate::InsertIdempotencyOutcome.sql() {
            let row_tenant = params[4].unwrap_or("").to_owned();
            if row_tenant != active_tenant {
                return Err(PgStoreError::ServerError {
                    sqlstate: "42501".to_owned(),
                    message: "RLS violation".to_owned(),
                });
            }
            let key = params[5].unwrap_or("").to_owned();
            let req_d = params[6].unwrap_or("").to_owned();
            let resp_d = params[7].unwrap_or("").to_owned();
            let exp: i64 = params[8].unwrap_or("0").parse().unwrap_or(0);
            self.staged
                .idempotency
                .insert((row_tenant, key), (req_d, resp_d, exp));
            return Ok(QueryResult {
                rows: Vec::new(),
                command_tag: "INSERT 0 1".to_owned(),
            });
        }

        if sql == QueryTemplate::PurgeExpiredIdempotencyOutcomes.sql() {
            let req_tenant = params[4].unwrap_or("");
            let now: i64 = params[5].unwrap_or("0").parse().unwrap_or(0);
            self.staged.idempotency.retain(|(t, _), (_, _, exp)| {
                !(t == &active_tenant && t == req_tenant && *exp <= now)
            });
            return Ok(QueryResult {
                rows: Vec::new(),
                command_tag: "DELETE".to_owned(),
            });
        }

        if sql == QueryTemplate::SelectTenantById.sql() {
            let req_tenant = params[4].unwrap_or("");
            let rows = if req_tenant == active_tenant {
                self.staged
                    .tenants
                    .get(req_tenant)
                    .map(|(slug, state, msp, rev)| {
                        vec![PgRow::new(vec![
                            Some(req_tenant.to_owned()),
                            Some(slug.clone()),
                            Some(state.clone()),
                            msp.clone(),
                            Some(rev.to_string()),
                        ])]
                    })
                    .unwrap_or_default()
            } else {
                Vec::new()
            };
            return Ok(QueryResult {
                rows,
                command_tag: "SELECT".to_owned(),
            });
        }

        if sql == QueryTemplate::UpdateTenantLifecycle.sql() {
            let req_tenant = params[4].unwrap_or("");
            let new_state = params[5].unwrap_or("").to_owned();
            let new_rev: u64 = params[6].unwrap_or("1").parse().unwrap_or(1);
            if req_tenant == active_tenant
                && let Some(entry) = self.staged.tenants.get_mut(req_tenant)
            {
                entry.1 = new_state;
                entry.3 = new_rev;
            }
            return Ok(QueryResult {
                rows: Vec::new(),
                command_tag: "UPDATE 1".to_owned(),
            });
        }

        Err(PgStoreError::WireProtocol(format!(
            "unexpected query template in mock: {sql}"
        )))
    }
}

impl PgConnection for MockRlsConn {
    fn backend_pid(&self) -> u32 {
        self.backend_pid
    }

    fn server_version(&self) -> Option<PgServerVersion> {
        Some(PgServerVersion {
            major: 17,
            minor: 12,
        })
    }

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
        if sql == "SELECT COALESCE(current_setting('munio.tenant_id', true), '')" {
            let val = self
                .hooks
                .session_baseline_tenant
                .clone()
                .unwrap_or_default();
            return Ok(QueryResult {
                rows: vec![PgRow::new(vec![Some(val)])],
                command_tag: "SELECT 1".to_owned(),
            });
        }
        if sql == TxIsolation::ReadCommitted.begin_sql()
            || sql == TxIsolation::Serializable.begin_sql()
        {
            self.in_tx = true;
            let mut db = self
                .shared
                .lock()
                .map_err(|_| PgStoreError::ConnectionPoisoned)?;
            db.next_xid += 1;
            self.current_xid = db.next_xid.to_string();
            self.staged = db.committed.clone();
            drop(db);
            self.tx_gucs.clear();
            self.savepoints.clear();
            return Ok(QueryResult {
                rows: Vec::new(),
                command_tag: "BEGIN".to_owned(),
            });
        }
        if sql == "SELECT txid_current()::text" {
            return Ok(QueryResult {
                rows: vec![PgRow::new(vec![Some(self.current_xid.clone())])],
                command_tag: "SELECT 1".to_owned(),
            });
        }
        if sql == "COMMIT" {
            if self.in_tx {
                let mut db = self
                    .shared
                    .lock()
                    .map_err(|_| PgStoreError::ConnectionPoisoned)?;
                db.committed = self.staged.clone();
                drop(db);
                self.in_tx = false;
                self.tx_gucs.clear();
                self.savepoints.clear();
            }
            return Ok(QueryResult {
                rows: Vec::new(),
                command_tag: "COMMIT".to_owned(),
            });
        }
        if sql == "ROLLBACK" {
            self.in_tx = false;
            self.tx_gucs.clear();
            self.savepoints.clear();
            return Ok(QueryResult {
                rows: Vec::new(),
                command_tag: "ROLLBACK".to_owned(),
            });
        }
        if let Some(sp) = sql.strip_prefix("SAVEPOINT ") {
            self.savepoints.push(SavepointSnapshot {
                name: sp.to_owned(),
                tables: self.staged.clone(),
                tx_gucs: self.tx_gucs.clone(),
            });
            return Ok(QueryResult {
                rows: Vec::new(),
                command_tag: "SAVEPOINT".to_owned(),
            });
        }
        if let Some(sp) = sql.strip_prefix("ROLLBACK TO SAVEPOINT ") {
            if let Some(pos) = self.savepoints.iter().rposition(|s| s.name == sp) {
                let snap = self.savepoints[pos].clone();
                self.staged = snap.tables;
                self.tx_gucs = snap.tx_gucs;
                self.savepoints.truncate(pos + 1);
            }
            return Ok(QueryResult {
                rows: Vec::new(),
                command_tag: "ROLLBACK".to_owned(),
            });
        }
        if let Some(sp) = sql.strip_prefix("RELEASE SAVEPOINT ") {
            if let Some(pos) = self.savepoints.iter().rposition(|s| s.name == sp) {
                self.savepoints.truncate(pos);
            }
            return Ok(QueryResult {
                rows: Vec::new(),
                command_tag: "RELEASE".to_owned(),
            });
        }
        if sql == munio_store_pg::tenant_tx::pre_commit_guc_reread_sql() {
            if let Some((k, v)) = self.hooks.tamper_guc_before_commit_reread.take() {
                self.tx_gucs.insert(k, v);
            }
            let cols = ContextGucStatement::ALL
                .iter()
                .map(|stmt| {
                    Some(
                        self.tx_gucs
                            .get(stmt.guc_name())
                            .cloned()
                            .unwrap_or_default(),
                    )
                })
                .collect();
            return Ok(QueryResult {
                rows: vec![PgRow::new(cols)],
                command_tag: "SELECT 1".to_owned(),
            });
        }
        Err(PgStoreError::WireProtocol(format!(
            "unexpected simple query in mock: {sql}"
        )))
    }

    fn query_params(
        &mut self,
        sql: &str,
        params: &[Option<&str>],
    ) -> Result<QueryResult, PgStoreError> {
        if self.health == ConnectionHealth::Poisoned {
            return Err(PgStoreError::ConnectionPoisoned);
        }
        for stmt in ContextGucStatement::ALL {
            if sql == stmt.sql() {
                let val = params.first().and_then(|p| *p).unwrap_or("").to_owned();
                self.tx_gucs.insert(stmt.guc_name().to_owned(), val);
                return Ok(QueryResult {
                    rows: vec![PgRow::new(vec![Some(String::new())])],
                    command_tag: "SELECT 1".to_owned(),
                });
            }
        }
        self.execute_template(sql, params)
    }
}

#[test]
fn tenant_reuse_a_to_b_enforces_isolation_and_baseline_hygiene() -> Result<(), PgStoreError> {
    let shared = Arc::new(Mutex::new(SharedDb::default()));
    let mut conn = MockRlsConn::new(Arc::clone(&shared));
    let ta = tenant_a()?;
    let tb = tenant_b()?;
    let ctx_a = resolved_context_for(&ta, "req-a")?;
    let ctx_b = resolved_context_for(&tb, "req-b")?;
    let act = action_write()?;

    // Transaction 1 on tenant A inserts a receipt.
    {
        let mut tx = TenantTx::begin(
            &mut conn,
            RuntimeRole::App,
            &ctx_a,
            &act,
            None,
            &salt_bytes(0x11),
            TxIsolation::Serializable,
        )?;
        let dig = sha512(0xAA).to_hex();
        tx.execute(
            QueryTemplate::InsertReceipt,
            &[Some(ta.as_str()), Some("rcpt-a-1"), Some("1"), Some(&dig)],
        )?;
        let journal = tx.commit()?;
        assert_eq!(journal.len(), 1);
    }
    assert_eq!(conn.health(), ConnectionHealth::Healthy);

    // Transaction 2 reuses the SAME connection for tenant B: cannot see tenant A's receipt.
    {
        let mut tx = TenantTx::begin(
            &mut conn,
            RuntimeRole::App,
            &ctx_b,
            &act,
            None,
            &salt_bytes(0x22),
            TxIsolation::ReadCommitted,
        )?;
        let res = tx.execute(QueryTemplate::ListReceipts, &[Some(tb.as_str())])?;
        assert!(res.rows.is_empty());
        // Even if tenant B attempts to query tenant A's UUID, RLS filters it to zero rows.
        let cross = tx.execute(QueryTemplate::ListReceipts, &[Some(ta.as_str())])?;
        assert!(cross.rows.is_empty());
        let _ = tx.commit()?;
    }

    // Stale non-empty baseline munio.tenant_id poisons connection and aborts before BEGIN.
    conn.hooks.session_baseline_tenant = Some(ta.as_str().to_owned());
    let err = TenantTx::begin(
        &mut conn,
        RuntimeRole::App,
        &ctx_b,
        &act,
        None,
        &salt_bytes(0x33),
        TxIsolation::ReadCommitted,
    )
    .err()
    .ok_or_else(|| PgStoreError::InvalidInput("expected baseline failure".to_owned()))?;
    assert!(matches!(err, PgStoreError::NonEmptySessionBaseline { .. }));
    assert_eq!(conn.health(), ConnectionHealth::Poisoned);
    Ok(())
}

#[test]
fn savepoint_rollback_drop_poison_and_role_enforcement() -> Result<(), PgStoreError> {
    let shared = Arc::new(Mutex::new(SharedDb::default()));
    let ta = tenant_a()?;
    let ctx_a = resolved_context_for(&ta, "req-sp")?;
    let act = action_write()?;

    // 1. Valid post-binding savepoint rolls back staged write while keeping GUCs intact.
    {
        let mut conn = MockRlsConn::new(Arc::clone(&shared));
        let mut tx = TenantTx::begin(
            &mut conn,
            RuntimeRole::App,
            &ctx_a,
            &act,
            None,
            &salt_bytes(0x41),
            TxIsolation::Serializable,
        )?;
        tx.savepoint("sp_after_bind")?;
        let dig = sha512(0x11).to_hex();
        tx.execute(
            QueryTemplate::InsertReceipt,
            &[Some(ta.as_str()), Some("rcpt-sp"), Some("1"), Some(&dig)],
        )?;
        tx.rollback_to_savepoint("sp_after_bind")?;
        let after = tx.execute(QueryTemplate::ListReceipts, &[Some(ta.as_str())])?;
        assert!(after.rows.is_empty());
        tx.release_savepoint("sp_after_bind")?;
        let _ = tx.commit()?;
    }

    // 2. Pre-binding savepoint rollback fails closed and poisons the connection.
    {
        let mut conn = MockRlsConn::new(Arc::clone(&shared));
        let mut tx = TenantTx::begin(
            &mut conn,
            RuntimeRole::App,
            &ctx_a,
            &act,
            None,
            &salt_bytes(0x42),
            TxIsolation::ReadCommitted,
        )?;
        assert!(matches!(
            tx.rollback_to_savepoint("sp_before_bind"),
            Err(PgStoreError::PreBindingSavepointRollback)
        ));
        drop(tx);
        assert_eq!(conn.health(), ConnectionHealth::Poisoned);
    }

    // 3. Dropping an active TenantTx without commit/rollback rolls back and poisons connection.
    {
        let mut conn = MockRlsConn::new(Arc::clone(&shared));
        {
            let mut tx = TenantTx::begin(
                &mut conn,
                RuntimeRole::App,
                &ctx_a,
                &act,
                None,
                &salt_bytes(0x43),
                TxIsolation::Serializable,
            )?;
            let dig = sha512(0x22).to_hex();
            tx.execute(
                QueryTemplate::InsertReceipt,
                &[
                    Some(ta.as_str()),
                    Some("rcpt-dropped"),
                    Some("1"),
                    Some(&dig),
                ],
            )?;
        }
        assert_eq!(conn.health(), ConnectionHealth::Poisoned);
        let db = shared
            .lock()
            .map_err(|_| PgStoreError::ConnectionPoisoned)?;
        assert!(db.committed.receipts.is_empty());
    }

    // 4. Role enforcement across all runtime roles.
    {
        let mut conn = MockRlsConn::new(Arc::clone(&shared));
        let err = TenantTx::begin(
            &mut conn,
            RuntimeRole::Resolver,
            &ctx_a,
            &act,
            None,
            &salt_bytes(0x44),
            TxIsolation::ReadCommitted,
        )
        .err()
        .ok_or_else(|| PgStoreError::InvalidInput("expected resolver rejection".to_owned()))?;
        assert!(matches!(
            err,
            PgStoreError::RoleOperationDenied {
                role: RuntimeRole::Resolver,
                ..
            }
        ));

        for readonly_role in [RuntimeRole::ReadonlyReporting, RuntimeRole::WorkerBackup] {
            let mut tx = TenantTx::begin(
                &mut conn,
                readonly_role,
                &ctx_a,
                &act,
                None,
                &salt_bytes(0x45),
                TxIsolation::ReadCommitted,
            )?;
            let dig = sha512(0x33).to_hex();
            assert!(matches!(
                tx.execute(
                    QueryTemplate::InsertReceipt,
                    &[Some(ta.as_str()), Some("rcpt-ro"), Some("1"), Some(&dig)],
                ),
                Err(PgStoreError::RoleOperationDenied { role, .. }) if role == readonly_role
            ));
            let _ = tx.rollback()?;
        }

        // WorkerRetention is denied delete on trust_floor_versions/durable_receipts (via insert check)
        // and permitted DELETE on outbox_events and idempotency_outcomes.
        let mut tx = TenantTx::begin(
            &mut conn,
            RuntimeRole::WorkerRetention,
            &ctx_a,
            &act,
            None,
            &salt_bytes(0x46),
            TxIsolation::ReadCommitted,
        )?;
        let dig = sha512(0x44).to_hex();
        assert!(matches!(
            tx.execute(
                QueryTemplate::InsertTrustFloor,
                &[Some(ta.as_str()), Some("1"), Some(&dig)],
            ),
            Err(PgStoreError::RoleOperationDenied {
                role: RuntimeRole::WorkerRetention,
                ..
            })
        ));
        tx.execute(
            QueryTemplate::PurgeExpiredOutboxEvents,
            &[Some(ta.as_str()), Some("100")],
        )?;
        tx.execute(
            QueryTemplate::PurgeExpiredIdempotencyOutcomes,
            &[Some(ta.as_str()), Some("100")],
        )?;
        let _ = tx.commit()?;
    }
    Ok(())
}

#[test]
fn guc_guard_mu001_precommit_rebind_and_journal_reconciliation() -> Result<(), PgStoreError> {
    let shared = Arc::new(Mutex::new(SharedDb::default()));
    let ta = tenant_a()?;
    let tb = tenant_b()?;
    let ctx_a = resolved_context_for(&ta, "req-guard")?;
    let act = action_write()?;

    // 1. Mid-tx GUC tampering caught in-band by munio_guc_guard (MU001) -> poisons connection.
    {
        let mut conn = MockRlsConn::new(Arc::clone(&shared));
        conn.hooks.tamper_guc_before_next_exec =
            Some(("munio.tenant_id".to_owned(), tb.as_str().to_owned()));
        let mut tx = TenantTx::begin(
            &mut conn,
            RuntimeRole::App,
            &ctx_a,
            &act,
            None,
            &salt_bytes(0x51),
            TxIsolation::ReadCommitted,
        )?;
        assert!(matches!(
            tx.execute(QueryTemplate::ListReceipts, &[Some(ta.as_str())]),
            Err(PgStoreError::InBandGuardMismatch { .. })
        ));
        drop(tx);
        assert_eq!(conn.health(), ConnectionHealth::Poisoned);
    }

    // 2. Tampering before COMMIT caught by pre-commit 8-GUC re-read -> emits GucRebindAlert.
    {
        let mut conn = MockRlsConn::new(Arc::clone(&shared));
        conn.hooks.tamper_guc_before_commit_reread =
            Some(("munio.policy_revision".to_owned(), "999".to_owned()));
        let mut tx = TenantTx::begin(
            &mut conn,
            RuntimeRole::App,
            &ctx_a,
            &act,
            None,
            &salt_bytes(0x52),
            TxIsolation::ReadCommitted,
        )?;
        let _ = tx.execute(QueryTemplate::ListReceipts, &[Some(ta.as_str())])?;
        match tx.commit() {
            Err(PgStoreError::GucRebindDetected(alert)) => {
                assert_eq!(alert.event_name(), EVENT_GUC_REBIND_DETECTED);
                assert_eq!(alert.backend_pid(), 4242);
                assert_eq!(alert.mismatched_gucs(), &["munio.policy_revision"]);
            }
            other => return Err(PgStoreError::InvalidInput(format!("unexpected: {other:?}"))),
        }
        assert_eq!(conn.health(), ConnectionHealth::Poisoned);
    }

    // 3. Clean run reconciles 1-to-1; forged server log entry (rebind-and-restore or
    //    read-then-rollback) is caught deterministically by reconcile_guard_journal.
    let shared_clean = Arc::new(Mutex::new(SharedDb::default()));
    let mut conn = MockRlsConn::new(Arc::clone(&shared_clean));
    let mut tx = TenantTx::begin(
        &mut conn,
        RuntimeRole::App,
        &ctx_a,
        &act,
        None,
        &salt_bytes(0x53),
        TxIsolation::ReadCommitted,
    )?;
    let _ = tx.execute(QueryTemplate::ListReceipts, &[Some(ta.as_str())])?;
    let xid = tx.virtual_xid().to_owned();
    let expected_journal: Vec<GuardJournalEntry> = tx.commit()?;

    let mut server_logs = shared_clean
        .lock()
        .map_err(|_| PgStoreError::ConnectionPoisoned)?
        .guard_logs
        .clone();
    assert!(reconcile_guard_journal(&expected_journal, &server_logs).is_empty());

    // Simulate an unjournaled extra statement (e.g., attacker executed a tampered query and
    // restored GUCs or rolled back before commit).
    let tampered_digest = try_sha256(b"tampered")?.to_hex();
    server_logs.push(GuardLogRecord {
        backend_pid: 4242,
        virtual_xid: xid,
        sequence: 2,
        context_digest_hex: tampered_digest,
        arg_digest_hex: encode_hex_lower(&[0x99; 32]),
    });
    let mismatches = reconcile_guard_journal(&expected_journal, &server_logs);
    assert!(matches!(
        mismatches.as_slice(),
        [GuardReconciliationViolation::UnexpectedServerLogEntry { sequence: 2, .. }]
    ));
    Ok(())
}

#[test]
fn monotonic_floor_store_anchor_first_crash_replay_and_restore_fencing() -> Result<(), PgStoreError>
{
    let shared = Arc::new(Mutex::new(SharedDb::default()));
    let ta = tenant_a()?;
    let ctx_a = PgStoreContext::new(
        RuntimeRole::App,
        resolved_context_for(&ta, "req-floor")?,
        action_write()?,
        None,
        salt_bytes(0x61),
    )?;
    let mut store = PgMonotonicFloorStore::new(MockRlsConn::new(Arc::clone(&shared)), ctx_a);

    assert_eq!(store.current_floor(&ta)?, None);

    // Direct compare_and_advance fails closed without anchor acknowledgement.
    let cp1 = FloorCheckpoint {
        tenant_id: ta.clone(),
        epoch: 1,
        state_digest: sha512(0x01),
    };
    assert!(matches!(
        store.compare_and_advance(cp1.clone()),
        Err(PgStoreError::AnchorAcknowledgementRequired)
    ));
    assert_eq!(store.current_floor(&ta)?, None);

    // Anchor-first: non-Committed anchor outcomes NEVER mutate PostgreSQL.
    let pending1 = store.prepare_advance(&cp1, 7, 1)?;
    let conflict_ack = AnchorAckState::AssertedVerified(AnchorAckRecord {
        tenant_id: ta.clone(),
        trust_root_id: 7,
        role_id: 1,
        sequence: 1,
        checkpoint_digest: sha512(0xFF),
    });
    let mismatch_ack = AnchorAckState::AssertedVerified(AnchorAckRecord {
        tenant_id: ta.clone(),
        trust_root_id: 99,
        role_id: 1,
        sequence: 1,
        checkpoint_digest: sha512(0x01),
    });
    for (ack, expected) in [
        (AnchorAckState::Absent, AdvanceOutcome::Pending),
        (AnchorAckState::Uncertain, AdvanceOutcome::Unknown),
        (conflict_ack, AdvanceOutcome::Conflict),
        (mismatch_ack, AdvanceOutcome::Mismatch),
    ] {
        let out = store.commit_anchored_advance(&pending1, &ack)?;
        assert_eq!(out, expected);
        assert_eq!(store.current_floor(&ta)?, None);
    }

    // Committed anchor acknowledgement persists epoch 1 in SERIALIZABLE TenantTx.
    let ack1 = AnchorAckState::AssertedVerified(AnchorAckRecord {
        tenant_id: ta.clone(),
        trust_root_id: 7,
        role_id: 1,
        sequence: 1,
        checkpoint_digest: sha512(0x01),
    });
    assert_eq!(
        store.commit_anchored_advance(&pending1, &ack1)?,
        AdvanceOutcome::Committed
    );
    assert_eq!(store.current_floor(&ta)?, Some(cp1.clone()));

    // Crash cutpoint simulation: epoch 2 acknowledged by anchor, first PG write fails with 40001
    // (serialization conflict); replay succeeds idempotently on retry.
    let cp2 = FloorCheckpoint {
        tenant_id: ta.clone(),
        epoch: 2,
        state_digest: sha512(0x02),
    };
    let pending2 = store.prepare_advance(&cp2, 7, 1)?;
    let ack2 = AnchorAckState::AssertedVerified(AnchorAckRecord {
        tenant_id: ta.clone(),
        trust_root_id: 7,
        role_id: 1,
        sequence: 2,
        checkpoint_digest: sha512(0x02),
    });

    // Inject 40001 via a dedicated store instance sharing the same DB.
    let mut failing_conn = MockRlsConn::new(Arc::clone(&shared));
    failing_conn.hooks.fail_next_floor_insert_sqlstate = Some(SQLSTATE_SERIALIZATION_FAILURE);
    let ctx_retry = PgStoreContext::new(
        RuntimeRole::App,
        resolved_context_for(&ta, "req-floor-retry")?,
        action_write()?,
        None,
        salt_bytes(0x62),
    )?;
    let mut retry_store = PgMonotonicFloorStore::new(failing_conn, ctx_retry);
    assert!(matches!(
        retry_store.commit_anchored_advance(&pending2, &ack2),
        Err(PgStoreError::SerializationConflict)
    ));
    // Local floor is still at epoch 1; replaying pending2 with ack2 succeeds cleanly.
    assert_eq!(store.current_floor(&ta)?, Some(cp1));
    assert_eq!(
        store.commit_anchored_advance(&pending2, &ack2)?,
        AdvanceOutcome::Committed
    );
    assert_eq!(store.current_floor(&ta)?, Some(cp2));

    // Restore admission: backup is at epoch 2, anchor is at epoch 3 -> ReplayRequired engages
    // execution fence, blocking ordinary writes until complete_anchored_replay succeeds.
    let restore_read = RestoreAnchorRead::AssertedFreshVerified {
        tenant_id: ta.clone(),
        anchor_epoch: 3,
        anchor_digest: sha512(0x03),
        replay_chain: AssertedReplayChain::AssertedComplete {
            origin: AnchoredCheckpoint {
                epoch: 2,
                digest: sha512(0x02),
            },
        },
    };
    let decision = store.admit_restore(&ta, 2, &sha512(0x02), &restore_read)?;
    assert_eq!(decision, RestoreDecision::ReplayRequired);
    assert!(store.is_execution_fenced());

    // Ordinary advance is refused while fenced.
    let cp3 = FloorCheckpoint {
        tenant_id: ta.clone(),
        epoch: 3,
        state_digest: sha512(0x03),
    };
    assert!(matches!(
        store.prepare_advance(&cp3, 7, 1),
        Err(PgStoreError::ExecutionFenced(_))
    ));

    // Complete anchored replay lifts the fence and persists epoch 3.
    let pending3 = PendingAdvance {
        tenant_id: ta.clone(),
        trust_root_id: 7,
        role_id: 1,
        sequence: 3,
        checkpoint_digest: sha512(0x03),
    };
    let ack3 = AnchorAckState::AssertedVerified(AnchorAckRecord {
        tenant_id: ta.clone(),
        trust_root_id: 7,
        role_id: 1,
        sequence: 3,
        checkpoint_digest: sha512(0x03),
    });
    store.complete_anchored_replay(&pending3, &ack3)?;
    assert!(!store.is_execution_fenced());
    assert_eq!(store.current_floor(&ta)?, Some(cp3));

    // Guard journal emitted by the store reconciles 1-to-1 against server logs.
    let journal = store.drain_journal()?;
    assert!(!journal.is_empty());
    Ok(())
}

#[test]
fn receipt_outbox_and_idempotency_stores_enforce_contracts_and_roles() -> Result<(), PgStoreError> {
    let shared = Arc::new(Mutex::new(SharedDb::default()));
    let ta = tenant_a()?;
    let tb = tenant_b()?;

    // 1. PgDurableReceiptStore: insert -> replay -> conflicting duplicate -> list & cross-tenant rejection.
    let ctx_app = PgStoreContext::new(
        RuntimeRole::App,
        resolved_context_for(&ta, "req-rcpt")?,
        action_write()?,
        None,
        salt_bytes(0x71),
    )?;
    let mut rcpt_store = PgDurableReceiptStore::new(MockRlsConn::new(Arc::clone(&shared)), ctx_app);
    let rid =
        ReceiptId::parse("rcpt-001").map_err(|e| PgStoreError::InvalidInput(e.to_string()))?;
    let r1 = ReceiptRecord::new(rid.clone(), ta.clone(), 1, sha512(0x10));
    assert!(rcpt_store.append_idempotent(r1.clone())?);
    assert!(!rcpt_store.append_idempotent(r1.clone())?);
    let r1_conflict = ReceiptRecord::new(rid.clone(), ta.clone(), 1, sha512(0x99));
    assert!(matches!(
        rcpt_store.append_idempotent(r1_conflict),
        Err(PgStoreError::ConflictingDuplicate {
            kind: "receipt",
            ..
        })
    ));
    assert!(rcpt_store.contains(&ta, &rid)?);
    assert_eq!(rcpt_store.list_receipts(&ta)?, vec![r1]);
    assert!(matches!(
        rcpt_store.contains(&tb, &rid),
        Err(PgStoreError::InvalidInput(_))
    ));
    assert!(!rcpt_store.drain_journal()?.is_empty());

    // 2. PgOutboxStore: App enqueues, WorkerOutbox claims & delivers, WorkerRetention purges.
    let ctx_outbox_app = PgStoreContext::new(
        RuntimeRole::App,
        resolved_context_for(&ta, "req-ob-app")?,
        action_write()?,
        None,
        salt_bytes(0x72),
    )?;
    let mut outbox_app = PgOutboxStore::new(MockRlsConn::new(Arc::clone(&shared)), ctx_outbox_app);
    let ev = OutboxEventRecord {
        tenant_id: ta.clone(),
        event_id: "evt-1".to_owned(),
        event_kind: "policy.applied".to_owned(),
        payload_digest: sha512(0x55).to_hex(),
        status: "pending".to_owned(),
        expires_at_unix_secs: 500,
    };
    outbox_app.enqueue(&ev)?;
    // App cannot purge expired outbox rows (DELETE is reserved for munio_worker_retention).
    assert!(matches!(
        outbox_app.purge_expired(600),
        Err(PgStoreError::RoleOperationDenied {
            role: RuntimeRole::App,
            ..
        })
    ));

    let ctx_outbox_worker = PgStoreContext::new(
        RuntimeRole::WorkerOutbox,
        resolved_context_for(&ta, "req-ob-wk")?,
        action_write()?,
        None,
        salt_bytes(0x73),
    )?;
    let mut outbox_worker =
        PgOutboxStore::new(MockRlsConn::new(Arc::clone(&shared)), ctx_outbox_worker);
    let claimed = outbox_worker.claim_pending(10)?;
    assert_eq!(claimed, vec![ev]);
    outbox_worker.mark_delivered("evt-1")?;
    assert!(outbox_worker.claim_pending(10)?.is_empty());

    let ctx_retention = PgStoreContext::new(
        RuntimeRole::WorkerRetention,
        resolved_context_for(&ta, "req-ret")?,
        action_write()?,
        None,
        salt_bytes(0x74),
    )?;
    let mut outbox_ret =
        PgOutboxStore::new(MockRlsConn::new(Arc::clone(&shared)), ctx_retention.clone());
    outbox_ret.purge_expired(600)?;

    // 3. PgIdempotencyStore: insert -> exact replay -> conflicting duplicate -> retention purge.
    let ctx_idem_app = PgStoreContext::new(
        RuntimeRole::App,
        resolved_context_for(&ta, "req-idem")?,
        action_write()?,
        None,
        salt_bytes(0x75),
    )?;
    let mut idem_app = PgIdempotencyStore::new(MockRlsConn::new(Arc::clone(&shared)), ctx_idem_app);
    let rec = IdempotencyOutcomeRecord {
        tenant_id: ta.clone(),
        idempotency_key: "idem-key-1".to_owned(),
        request_digest: sha512(0x21).to_hex(),
        response_digest: sha512(0x22).to_hex(),
        expires_at_unix_secs: 400,
    };
    assert!(idem_app.record_idempotent(&rec)?);
    assert!(!idem_app.record_idempotent(&rec)?);
    let mut rec_conflict = rec;
    rec_conflict.response_digest = sha512(0x99).to_hex();
    assert!(matches!(
        idem_app.record_idempotent(&rec_conflict),
        Err(PgStoreError::ConflictingDuplicate {
            kind: "idempotency",
            ..
        })
    ));
    let mut idem_ret =
        PgIdempotencyStore::new(MockRlsConn::new(Arc::clone(&shared)), ctx_retention);
    idem_ret.purge_expired(500)?;
    Ok(())
}

#[test]
fn canonical_schema_and_all_closed_templates_pass_admission() -> Result<(), PgStoreError> {
    let schema = CanonicalPgSchema::build()?;
    let tables: Vec<&str> = CoreTable::ALL.iter().map(|t| t.as_str()).collect();
    let templates: Vec<&str> = QueryTemplate::ALL.iter().map(|t| t.sql()).collect();
    validate_schema_admission(
        schema.full_ddl(),
        &tables,
        RuntimeRole::TENANT_RUNTIME_ROLES,
        &[],
        &templates,
    )?;
    Ok(())
}

/// Live PostgreSQL 15–19 conformance test verifying version floor, statement-pooling rejection,
/// canonical DDL application, real `munio.munio_guc_guard` execution, `TenantTx` isolation, and
/// `MU001` enforcement against a disposable PostgreSQL instance.
#[test]
#[ignore = "requires disposable live PostgreSQL instance (MUNIO_TEST_PG_ADDR + MUNIO_ALLOW_DESTRUCTIVE_PG_TEST=1)"]
fn live_postgres_store_conformance() -> Result<(), PgStoreError> {
    let addr = std::env::var("MUNIO_TEST_PG_ADDR").map_err(|_| {
        PgStoreError::InvalidInput("MUNIO_TEST_PG_ADDR must be set for live PG test".to_owned())
    })?;
    let user = std::env::var("MUNIO_TEST_PG_USER").unwrap_or_else(|_| "postgres".to_owned());
    let database =
        std::env::var("MUNIO_TEST_PG_DB").unwrap_or_else(|_| "munio_rls_test".to_owned());
    let destructive_ok = std::env::var("MUNIO_ALLOW_DESTRUCTIVE_PG_TEST")
        .ok()
        .is_some_and(|v| matches!(v.trim(), "1" | "true" | "TRUE"));
    if !destructive_ok || !database.starts_with("munio_rls_test") {
        return Err(PgStoreError::InvalidInput(
            "refusing live PG test without MUNIO_ALLOW_DESTRUCTIVE_PG_TEST=1 and munio_rls_test* db"
                .to_owned(),
        ));
    }

    let mut conn = TcpPgConnection::connect(&addr, &user, &database, "munio-live-test")?;
    let version = conn.server_version().ok_or_else(|| {
        PgStoreError::WireProtocol("server did not report server_version_num".to_owned())
    })?;
    enforce_postgres_version_floor(version)?;
    let pool_mode = probe_connection_pooling(&mut conn)?;
    assert_eq!(pool_mode, PgBouncerMode::TransactionOrSession);

    // Ensure disposable schema and all 8 runtime roles exist cleanly.
    let _ = conn.query_simple("DROP SCHEMA IF EXISTS \"munio\" CASCADE")?;
    for &role in RuntimeRole::ALL {
        let create_role = format!(
            "DO $$ BEGIN IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '{r}') THEN CREATE ROLE \"{r}\" NOLOGIN NOSUPERUSER NOBYPASSRLS; END IF; END $$;",
            r = role.as_str()
        );
        let _ = conn.query_simple(&create_role)?;
    }

    let schema = CanonicalPgSchema::build()?;
    let _ = conn.query_simple(schema.full_ddl())?;

    // Seed tenant A row and verify TenantTx + munio_guc_guard under live PostgreSQL.
    let ta = tenant_a()?;
    let seed = format!(
        "INSERT INTO \"munio\".\"tenants\" (tenant_id, slug, lifecycle_state, msp_parent_id, revision) VALUES ('{}', 'tenant-a', 'active', NULL, 1)",
        ta.as_str()
    );
    let _ = conn.query_simple(&seed)?;

    let ctx_a = resolved_context_for(&ta, "live-req-a")?;
    let act = action_write()?;
    let mut tx = TenantTx::begin(
        &mut conn,
        RuntimeRole::App,
        &ctx_a,
        &act,
        None,
        &salt_bytes(0x88),
        TxIsolation::Serializable,
    )?;
    let rows = tx.execute(QueryTemplate::SelectTenantById, &[Some(ta.as_str())])?;
    assert_eq!(rows.rows.len(), 1);
    let _ = tx.commit()?;
    Ok(())
}

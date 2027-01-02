#![forbid(unsafe_code)]
//! Deterministic in-memory PostgreSQL RLS lifecycle and adversarial test suite for
//! `munio-store-pg`, plus an explicitly `#[ignore]`d live PostgreSQL 15–19 conformance test gated
//! on `MUNIO_TEST_PG_SOCKET` and `MUNIO_ALLOW_DESTRUCTIVE_PG_TEST=1`.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use munio_contracts::digest::{Sha256Digest, Sha512Digest};
use munio_contracts::ids::{PrincipalId, TenantId};
use munio_contracts::ports::{
    AnchorAckRecord, AnchorAckState, DurableReceiptStore, FloorCheckpoint, FloorReader,
    PendingAdvance, ReceiptId, ReceiptRecord,
};
use munio_contracts::tenancy::{
    ContextGucStatement, RLS_RESOLVER_TENANT_DISCOVERY_PREDICATE_PG_NORMALIZED,
    RLS_RESTRICTIVE_TENANT_PREDICATE_PG_NORMALIZED,
};
use munio_crypto::digest::try_sha256;
use munio_kernel::trust::{
    AdvanceOutcome, AnchoredCheckpoint, AssertedReplayChain, RestoreAnchorRead, RestoreDecision,
};
use munio_store_pg::error::{
    PgStoreError, SQLSTATE_GUC_GUARD_MISMATCH, SQLSTATE_SERIALIZATION_FAILURE,
    SQLSTATE_UNIQUE_VIOLATION,
};
use munio_store_pg::floor_store::{
    IdempotencyOutcomeRecord, MAX_SERIALIZATION_RETRIES, NewOutboxEvent, OutboxEventStatus,
    PgDurableReceiptStore, PgIdempotencyStore, PgMonotonicFloorStore, PgOutboxStore,
    PgStoreContext, RestoreFenceState,
};
use munio_store_pg::guc_audit::{
    EVENT_GUC_REBIND_DETECTED, GuardAuditSink, GuardJournalEntry, GuardLogRecord,
    GuardReconciliationViolation, parse_and_reconcile_guard_logs, reconcile_guard_journal,
};
use munio_store_pg::roles::{
    CoreTable, RoleOperation, RuntimeRole, VerifiedRoleConnection, is_role_operation_admitted,
};
use munio_store_pg::schema::{
    CanonicalPgSchema, MIGRATOR_POSTURE_CHECK_SQL, MIGRATOR_ROLE_NAME, VerifiedCatalogConnection,
    VerifiedMigratorConnection, install_admitted_schema, render_guc_guard_body_sql,
    validate_schema_admission,
};
use munio_store_pg::tenant_tx::{
    QueryTemplate, TenantTx, TxIsolation, compute_salted_context_digest, encode_hex_lower,
};
use munio_store_pg::wire::{
    ConnectionHealth, PgConnection, PgRow, PgServerVersion, PgTransactionStatus, QueryResult,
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

#[derive(Debug, Clone)]
struct OutboxRow {
    kind: String,
    payload_digest: String,
    status: String,
    expires_at: i64,
    claimed_by: Option<String>,
    lease_expires_at: Option<i64>,
}

#[derive(Debug, Clone, Default)]
struct DbTables {
    // (tenant_id, epoch) -> state_digest_hex
    floors: BTreeMap<(String, u64), String>,
    // tenant_id -> latest_epoch (serialized per-tenant trust_floor_heads CAS)
    floor_heads: BTreeMap<String, u64>,
    // tenant_id -> (fenced, required_epoch, reason, updated_at_epoch)
    fences: BTreeMap<String, (bool, u64, String, u64)>,
    // (tenant_id, receipt_id) -> (seq, floor_epoch, payload_digest_hex)
    receipts: BTreeMap<(String, String), (u64, u64, String)>,
    // tenant_id -> per-tenant monotonic receipt sequence allocator
    receipt_sequences: BTreeMap<String, u64>,
    // (tenant_id, event_id) -> OutboxRow
    outbox: BTreeMap<(String, String), OutboxRow>,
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
    // Optional baseline GUC `(name, value)` returned before BEGIN (simulating leaked session GUC).
    session_baseline_guc: Option<(String, String)>,
    // Optional mutation applied to a GUC right before next guarded statement execution.
    tamper_guc_before_next_exec: Option<(String, String)>,
    // Optional mutation applied to a GUC right before pre-commit re-read.
    tamper_guc_before_commit_reread: Option<(String, String)>,
    // Countdown of SQLSTATE failures returned on INSERT into trust_floor_versions.
    fail_floor_inserts_remaining: usize,
    fail_floor_insert_sqlstate: Option<&'static str>,
}

/// Deterministic in-memory PostgreSQL RLS + `munio_guc_guard` connection for testing.
struct MockRlsConn {
    role: RuntimeRole,
    migrator: bool,
    backend_pid: u32,
    health: ConnectionHealth,
    shared: Arc<Mutex<SharedDb>>,
    in_tx: bool,
    current_xid: String,
    staged: DbTables,
    tx_gucs: BTreeMap<String, String>,
    savepoints: Vec<SavepointSnapshot>,
    hooks: std::cell::RefCell<FaultHooks>,
}

impl MockRlsConn {
    fn new(shared: Arc<Mutex<SharedDb>>, role: RuntimeRole) -> Self {
        Self {
            role,
            migrator: false,
            backend_pid: 4242,
            health: ConnectionHealth::Healthy,
            shared,
            in_tx: false,
            current_xid: String::new(),
            staged: DbTables::default(),
            tx_gucs: BTreeMap::new(),
            savepoints: Vec::new(),
            hooks: std::cell::RefCell::new(FaultHooks::default()),
        }
    }

    fn migrator(shared: Arc<Mutex<SharedDb>>) -> Self {
        Self {
            migrator: true,
            ..Self::new(shared, RuntimeRole::App)
        }
    }

    fn active_role_name(&self) -> &'static str {
        if self.migrator {
            MIGRATOR_ROLE_NAME
        } else {
            self.role.as_str()
        }
    }

    fn verified(
        shared: Arc<Mutex<SharedDb>>,
        role: RuntimeRole,
    ) -> Result<VerifiedCatalogConnection<Self>, PgStoreError> {
        let role_verified = VerifiedRoleConnection::establish(Self::new(shared, role), role)?;
        VerifiedCatalogConnection::verify(role_verified)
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
        if let Some((k, v)) = self.hooks.borrow_mut().tamper_guc_before_next_exec.take() {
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
        let tx_nonce = params.get(4).and_then(|p| *p).unwrap_or("");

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
                virtual_xid: tx_nonce.to_owned(),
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
            let req_tenant = params[5].unwrap_or("");
            let mut best: Option<(u64, String)> = None;
            for ((t, epoch), digest) in &self.staged.floors {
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

        if sql.contains("INSERT INTO \"munio\".\"trust_floor_heads\"") {
            let injected_code = {
                let mut hooks = self.hooks.borrow_mut();
                if hooks.fail_floor_inserts_remaining > 0 {
                    hooks.fail_floor_inserts_remaining -= 1;
                    Some(
                        hooks
                            .fail_floor_insert_sqlstate
                            .unwrap_or(SQLSTATE_SERIALIZATION_FAILURE),
                    )
                } else {
                    None
                }
            };
            if let Some(code) = injected_code {
                return Err(PgStoreError::ServerError {
                    sqlstate: code.to_owned(),
                    message: "injected floor insert failure".to_owned(),
                });
            }
            let row_tenant = params[5].unwrap_or("").to_owned();
            if row_tenant != active_tenant {
                return Err(PgStoreError::ServerError {
                    sqlstate: "42501".to_owned(),
                    message: "new row violates row-level security policy".to_owned(),
                });
            }
            let epoch: u64 = params[6]
                .unwrap_or("0")
                .parse()
                .map_err(|_| PgStoreError::WireProtocol("invalid epoch param".to_owned()))?;
            let digest = params[7].unwrap_or("").to_owned();
            let current_head = self
                .staged
                .floor_heads
                .get(&row_tenant)
                .copied()
                .unwrap_or(0);
            if epoch <= current_head {
                return Ok(QueryResult {
                    rows: Vec::new(),
                    command_tag: "INSERT 0 0".to_owned(),
                });
            }
            let key = (row_tenant.clone(), epoch);
            if self.staged.floors.contains_key(&key) {
                return Err(PgStoreError::ServerError {
                    sqlstate: SQLSTATE_UNIQUE_VIOLATION.to_owned(),
                    message: "duplicate key value violates unique constraint".to_owned(),
                });
            }
            self.staged.floor_heads.insert(row_tenant, epoch);
            self.staged.floors.insert(key, digest);
            return Ok(QueryResult {
                rows: vec![PgRow::new(vec![Some(epoch.to_string())])],
                command_tag: "INSERT 0 1".to_owned(),
            });
        }

        if sql == QueryTemplate::SelectRestoreFence.sql() {
            let req_tenant = params[5].unwrap_or("");
            let rows = if req_tenant == active_tenant {
                self.staged
                    .fences
                    .get(req_tenant)
                    .map(|(fenced, req_epoch, reason, upd_epoch)| {
                        vec![PgRow::new(vec![
                            Some(if *fenced { "t" } else { "f" }.to_owned()),
                            Some(req_epoch.to_string()),
                            Some(reason.clone()),
                            Some(upd_epoch.to_string()),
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

        if sql.contains("INSERT INTO \"munio\".\"trust_floor_restore_fences\"") {
            let row_tenant = params[5].unwrap_or("").to_owned();
            if row_tenant != active_tenant {
                return Err(PgStoreError::ServerError {
                    sqlstate: "42501".to_owned(),
                    message: "new row violates row-level security policy".to_owned(),
                });
            }
            let fenced = matches!(params[6].unwrap_or("false"), "t" | "true" | "TRUE" | "1");
            let req_epoch: u64 = params[7]
                .unwrap_or("0")
                .parse()
                .map_err(|_| PgStoreError::WireProtocol("invalid required_epoch".to_owned()))?;
            let reason = params[8].unwrap_or("").to_owned();
            let upd_epoch: u64 = params[9]
                .unwrap_or("0")
                .parse()
                .map_err(|_| PgStoreError::WireProtocol("invalid updated_at_epoch".to_owned()))?;
            self.staged
                .fences
                .insert(row_tenant, (fenced, req_epoch, reason, upd_epoch));
            return Ok(QueryResult {
                rows: Vec::new(),
                command_tag: "INSERT 0 1".to_owned(),
            });
        }

        if sql == QueryTemplate::SelectReceiptById.sql() {
            let req_tenant = params[5].unwrap_or("");
            let receipt_id = params[6].unwrap_or("");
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
            let req_tenant = params[5].unwrap_or("");
            let after_seq: u64 = params[6].unwrap_or("0").parse().unwrap_or(0);
            let limit: usize = params[7].unwrap_or("100").parse().unwrap_or(100);
            let mut items: Vec<(u64, String, u64, String)> = self
                .staged
                .receipts
                .iter()
                .filter(|((t, _), (seq, _, _))| {
                    t == &active_tenant && t == req_tenant && *seq > after_seq
                })
                .map(|((_, rid), (seq, epoch, dig))| (*seq, rid.clone(), *epoch, dig.clone()))
                .collect();
            items.sort_by_key(|x| x.0);
            let rows = items
                .into_iter()
                .take(limit)
                .map(|(seq, rid, epoch, dig)| {
                    PgRow::new(vec![
                        Some(seq.to_string()),
                        Some(rid),
                        Some(epoch.to_string()),
                        Some(dig),
                    ])
                })
                .collect();
            return Ok(QueryResult {
                rows,
                command_tag: "SELECT".to_owned(),
            });
        }

        if sql == QueryTemplate::InsertReceipt.sql() {
            let row_tenant = params[5].unwrap_or("").to_owned();
            if row_tenant != active_tenant {
                return Err(PgStoreError::ServerError {
                    sqlstate: "42501".to_owned(),
                    message: "new row violates row-level security policy".to_owned(),
                });
            }
            let receipt_id = params[6].unwrap_or("").to_owned();
            let floor_epoch: u64 = params[7]
                .unwrap_or("0")
                .parse()
                .map_err(|_| PgStoreError::WireProtocol("invalid floor_epoch".to_owned()))?;
            let digest = params[8].unwrap_or("").to_owned();
            let key = (row_tenant.clone(), receipt_id);
            if self.staged.receipts.contains_key(&key) {
                return Err(PgStoreError::ServerError {
                    sqlstate: SQLSTATE_UNIQUE_VIOLATION.to_owned(),
                    message: "duplicate receipt".to_owned(),
                });
            }
            let seq_entry = self.staged.receipt_sequences.entry(row_tenant).or_insert(0);
            *seq_entry += 1;
            let seq = *seq_entry;
            self.staged.receipts.insert(key, (seq, floor_epoch, digest));
            return Ok(QueryResult {
                rows: vec![PgRow::new(vec![Some(seq.to_string())])],
                command_tag: "INSERT 0 1".to_owned(),
            });
        }

        if sql == QueryTemplate::InsertOutboxEvent.sql() {
            let row_tenant = params[5].unwrap_or("").to_owned();
            if row_tenant != active_tenant {
                return Err(PgStoreError::ServerError {
                    sqlstate: "42501".to_owned(),
                    message: "RLS violation".to_owned(),
                });
            }
            let event_id = params[6].unwrap_or("").to_owned();
            let kind = params[7].unwrap_or("").to_owned();
            let digest = params[8].unwrap_or("").to_owned();
            let exp: i64 = params[9]
                .unwrap_or("0")
                .parse()
                .map_err(|_| PgStoreError::WireProtocol("invalid expires_at".to_owned()))?;
            self.staged.outbox.insert(
                (row_tenant, event_id),
                OutboxRow {
                    kind,
                    payload_digest: digest,
                    status: "pending".to_owned(),
                    expires_at: exp,
                    claimed_by: None,
                    lease_expires_at: None,
                },
            );
            return Ok(QueryResult {
                rows: Vec::new(),
                command_tag: "INSERT 0 1".to_owned(),
            });
        }

        if sql == QueryTemplate::ClaimPendingOutboxEvents.sql() {
            let req_tenant = params[5].unwrap_or("");
            let worker_id = params[6].unwrap_or("").to_owned();
            let now: i64 = params[7].unwrap_or("0").parse().unwrap_or(0);
            let lease_until: i64 = params[8].unwrap_or("0").parse().unwrap_or(0);
            let limit: usize = params[9].unwrap_or("0").parse().unwrap_or(0);
            let eligible_keys: Vec<(String, String)> = self
                .staged
                .outbox
                .iter()
                .filter(|((t, _), row)| {
                    t == &active_tenant
                        && t == req_tenant
                        && (row.status == "pending"
                            || (row.status == "claimed"
                                && row.lease_expires_at.is_some_and(|exp| exp <= now)))
                })
                .take(limit)
                .map(|(k, _)| k.clone())
                .collect();

            let mut rows = Vec::with_capacity(eligible_keys.len());
            for key in eligible_keys {
                if let Some(entry) = self.staged.outbox.get_mut(&key) {
                    entry.status = "claimed".to_owned();
                    entry.claimed_by = Some(worker_id.clone());
                    entry.lease_expires_at = Some(lease_until);
                    rows.push(PgRow::new(vec![
                        Some(key.1),
                        Some(entry.kind.clone()),
                        Some(entry.payload_digest.clone()),
                        Some(entry.status.clone()),
                        Some(entry.expires_at.to_string()),
                        entry.claimed_by.clone(),
                        entry.lease_expires_at.map(|v| v.to_string()),
                    ]));
                }
            }
            return Ok(QueryResult {
                rows,
                command_tag: "UPDATE".to_owned(),
            });
        }

        if sql == QueryTemplate::MarkOutboxEventDelivered.sql() {
            let req_tenant = params[5].unwrap_or("");
            let eid = params[6].unwrap_or("");
            let worker_id = params[7].unwrap_or("");
            let mut rows = Vec::new();
            if req_tenant == active_tenant
                && let Some(entry) = self
                    .staged
                    .outbox
                    .get_mut(&(req_tenant.to_owned(), eid.to_owned()))
                && entry.status == "claimed"
                && entry.claimed_by.as_deref() == Some(worker_id)
            {
                entry.status = "delivered".to_owned();
                entry.lease_expires_at = None;
                rows.push(PgRow::new(vec![Some(eid.to_owned())]));
            }
            return Ok(QueryResult {
                rows,
                command_tag: "UPDATE".to_owned(),
            });
        }

        if sql == QueryTemplate::PurgeExpiredOutboxEvents.sql() {
            let req_tenant = params[5].unwrap_or("");
            let now: i64 = params[6].unwrap_or("0").parse().unwrap_or(0);
            self.staged.outbox.retain(|(t, _), row| {
                !(t == &active_tenant && t == req_tenant && row.expires_at <= now)
            });
            return Ok(QueryResult {
                rows: Vec::new(),
                command_tag: "DELETE".to_owned(),
            });
        }

        if sql == QueryTemplate::SelectIdempotencyOutcome.sql() {
            let req_tenant = params[5].unwrap_or("");
            let key = params[6].unwrap_or("");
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
            let row_tenant = params[5].unwrap_or("").to_owned();
            if row_tenant != active_tenant {
                return Err(PgStoreError::ServerError {
                    sqlstate: "42501".to_owned(),
                    message: "RLS violation".to_owned(),
                });
            }
            let key = params[6].unwrap_or("").to_owned();
            let req_d = params[7].unwrap_or("").to_owned();
            let resp_d = params[8].unwrap_or("").to_owned();
            let exp: i64 = params[9]
                .unwrap_or("0")
                .parse()
                .map_err(|_| PgStoreError::WireProtocol("invalid expires_at".to_owned()))?;
            self.staged
                .idempotency
                .insert((row_tenant, key), (req_d, resp_d, exp));
            return Ok(QueryResult {
                rows: Vec::new(),
                command_tag: "INSERT 0 1".to_owned(),
            });
        }

        if sql == QueryTemplate::PurgeExpiredIdempotencyOutcomes.sql() {
            let req_tenant = params[5].unwrap_or("");
            let now: i64 = params[6].unwrap_or("0").parse().unwrap_or(0);
            self.staged.idempotency.retain(|(t, _), (_, _, exp)| {
                !(t == &active_tenant && t == req_tenant && *exp <= now)
            });
            return Ok(QueryResult {
                rows: Vec::new(),
                command_tag: "DELETE".to_owned(),
            });
        }

        if sql == QueryTemplate::SelectTenantById.sql() {
            let req_tenant = params[5].unwrap_or("");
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
            let req_tenant = params[5].unwrap_or("");
            let new_state = params[6].unwrap_or("").to_owned();
            let expected_rev: u64 = params[7].unwrap_or("0").parse().unwrap_or(0);
            let mut rows = Vec::new();
            if req_tenant == active_tenant
                && let Some(entry) = self.staged.tenants.get_mut(req_tenant)
                && entry.3 == expected_rev
            {
                entry.1 = new_state;
                entry.3 += 1;
                rows.push(PgRow::new(vec![Some(entry.3.to_string())]));
            }
            let count = rows.len();
            return Ok(QueryResult {
                rows,
                command_tag: format!("UPDATE {count}"),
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
            is_prerelease: false,
        })
    }

    fn health(&self) -> ConnectionHealth {
        self.health
    }

    fn transaction_status(&self) -> PgTransactionStatus {
        if self.in_tx {
            PgTransactionStatus::InTransaction
        } else {
            PgTransactionStatus::Idle
        }
    }

    fn mark_poisoned(&mut self) {
        self.health = ConnectionHealth::Poisoned;
    }

    fn query_simple(&mut self, sql: &str) -> Result<QueryResult, PgStoreError> {
        if self.health == ConnectionHealth::Poisoned {
            return Err(PgStoreError::ConnectionPoisoned);
        }
        if sql.contains("AS rls_posture_valid") {
            return Ok(QueryResult {
                rows: vec![PgRow::new(vec![Some("t".to_owned())])],
                command_tag: "SELECT 1".to_owned(),
            });
        }
        if sql.contains("FROM pg_catalog.pg_trigger t")
            || sql.contains("FROM pg_catalog.pg_rewrite r")
        {
            return Ok(QueryResult {
                rows: Vec::new(),
                command_tag: "SELECT 0".to_owned(),
            });
        }
        if sql.contains("p.proname = 'munio_guc_guard'") {
            return Ok(QueryResult {
                rows: vec![PgRow::new(vec![
                    Some("text, text, bigint, text, text".to_owned()),
                    Some("boolean".to_owned()),
                    Some("f".to_owned()),
                    Some("plpgsql".to_owned()),
                    Some("search_path=pg_catalog, pg_temp".to_owned()),
                    Some(MIGRATOR_ROLE_NAME.to_owned()),
                    Some(render_guc_guard_body_sql()),
                    Some("f".to_owned()),
                    Some("f".to_owned()),
                    Some("t".to_owned()),
                    Some(RuntimeRole::TENANT_RUNTIME_ROLES.len().to_string()),
                ])],
                command_tag: "SELECT 1".to_owned(),
            });
        }
        if sql.contains("FROM pg_catalog.pg_class c") && sql.contains("c.relkind IN ('r', 'p')") {
            let rows = CoreTable::ALL
                .iter()
                .map(|t| {
                    PgRow::new(vec![
                        Some(t.as_str().to_owned()),
                        Some("t".to_owned()),
                        Some("t".to_owned()),
                    ])
                })
                .collect();
            return Ok(QueryResult {
                rows,
                command_tag: "SELECT".to_owned(),
            });
        }
        if sql.contains("FROM pg_catalog.pg_policy p") {
            let mut rows = Vec::new();
            for &table in CoreTable::ALL {
                for &role in RuntimeRole::TENANT_RUNTIME_ROLES {
                    for (perm, suffix) in [("f", "rls_restrictive"), ("t", "rls_permissive")] {
                        rows.push(PgRow::new(vec![
                            Some(table.as_str().to_owned()),
                            Some(format!("{}_{}_{}", table.as_str(), role.as_str(), suffix)),
                            Some(perm.to_owned()),
                            Some("*".to_owned()),
                            Some(role.as_str().to_owned()),
                            Some(RLS_RESTRICTIVE_TENANT_PREDICATE_PG_NORMALIZED.to_owned()),
                            Some(RLS_RESTRICTIVE_TENANT_PREDICATE_PG_NORMALIZED.to_owned()),
                        ]));
                    }
                }
            }
            for (perm, name) in [
                ("f", "rls_r_tenants_munio_resolver"),
                ("t", "rls_p_tenants_munio_resolver"),
            ] {
                rows.push(PgRow::new(vec![
                    Some(CoreTable::Tenants.as_str().to_owned()),
                    Some(name.to_owned()),
                    Some(perm.to_owned()),
                    Some("r".to_owned()),
                    Some(RuntimeRole::Resolver.as_str().to_owned()),
                    Some(RLS_RESOLVER_TENANT_DISCOVERY_PREDICATE_PG_NORMALIZED.to_owned()),
                    Some(String::new()),
                ]));
            }
            return Ok(QueryResult {
                rows,
                command_tag: "SELECT".to_owned(),
            });
        }
        if sql.contains("FROM pg_catalog.pg_class c") && sql.contains("c.relkind = 'v'") {
            return Ok(QueryResult {
                rows: Vec::new(),
                command_tag: "SELECT 0".to_owned(),
            });
        }
        if sql.contains("FROM pg_catalog.pg_proc p") && sql.contains("p.prosecdef") {
            return Ok(QueryResult {
                rows: Vec::new(),
                command_tag: "SELECT 0".to_owned(),
            });
        }
        if sql.contains("pg_catalog.has_table_privilege(") {
            let mut rows = Vec::new();
            for &table in CoreTable::ALL {
                for priv_name in [
                    "SELECT",
                    "INSERT",
                    "UPDATE",
                    "DELETE",
                    "TRUNCATE",
                    "REFERENCES",
                    "TRIGGER",
                ] {
                    rows.push(PgRow::new(vec![
                        Some(table.as_str().to_owned()),
                        Some("public".to_owned()),
                        Some(priv_name.to_owned()),
                        Some("f".to_owned()),
                        Some("f".to_owned()),
                    ]));
                    for &role in RuntimeRole::ALL {
                        let admitted = match priv_name {
                            "SELECT" => {
                                is_role_operation_admitted(role, table, RoleOperation::Select)
                            }
                            "INSERT" => {
                                is_role_operation_admitted(role, table, RoleOperation::Insert)
                            }
                            "UPDATE" => {
                                is_role_operation_admitted(role, table, RoleOperation::Update)
                            }
                            "DELETE" => {
                                is_role_operation_admitted(role, table, RoleOperation::Delete)
                            }
                            _ => false,
                        };
                        let has_col =
                            admitted && matches!(priv_name, "SELECT" | "INSERT" | "UPDATE");
                        rows.push(PgRow::new(vec![
                            Some(table.as_str().to_owned()),
                            Some(role.as_str().to_owned()),
                            Some(priv_name.to_owned()),
                            Some(if admitted { "t" } else { "f" }.to_owned()),
                            Some(if has_col { "t" } else { "f" }.to_owned()),
                        ]));
                    }
                }
            }
            return Ok(QueryResult {
                rows,
                command_tag: "SELECT".to_owned(),
            });
        }
        if sql.contains("CREATE SCHEMA IF NOT EXISTS \"munio\"") {
            return Ok(QueryResult {
                rows: Vec::new(),
                command_tag: "CREATE SCHEMA".to_owned(),
            });
        }
        if sql == MIGRATOR_POSTURE_CHECK_SQL {
            let r = self.active_role_name().to_owned();
            return Ok(QueryResult {
                rows: vec![PgRow::new(vec![
                    Some(r.clone()),
                    Some(r),
                    Some("f".to_owned()),
                    Some("f".to_owned()),
                    Some("f".to_owned()),
                    Some("f".to_owned()),
                    Some("f".to_owned()),
                ])],
                command_tag: "SELECT 1".to_owned(),
            });
        }
        if sql == RuntimeRole::posture_check_sql() {
            let r = self.active_role_name().to_owned();
            return Ok(QueryResult {
                rows: vec![PgRow::new(vec![
                    Some(r.clone()),
                    Some(r),
                    Some("f".to_owned()),
                    Some("f".to_owned()),
                    Some("f".to_owned()),
                    Some("f".to_owned()),
                    Some("f".to_owned()),
                    Some("f".to_owned()),
                    Some("f".to_owned()),
                    Some("f".to_owned()),
                ])],
                command_tag: "SELECT 1".to_owned(),
            });
        }
        if sql == RuntimeRole::member_roles_check_sql() {
            return Ok(QueryResult {
                rows: vec![PgRow::new(vec![Some(self.active_role_name().to_owned())])],
                command_tag: "SELECT 1".to_owned(),
            });
        }
        if sql == RuntimeRole::ownership_check_sql() {
            return Ok(QueryResult {
                rows: vec![PgRow::new(vec![Some("0".to_owned())])],
                command_tag: "SELECT 1".to_owned(),
            });
        }
        if sql
            == "SELECT pg_catalog.pg_backend_pid()::bigint, l.virtualtransaction::text FROM pg_catalog.pg_locks l WHERE l.pid = pg_catalog.pg_backend_pid() AND l.locktype = 'virtualxid' LIMIT 1"
        {
            return Ok(QueryResult {
                rows: vec![PgRow::new(vec![
                    Some(self.backend_pid.to_string()),
                    Some(format!("3/{}", self.current_xid)),
                ])],
                command_tag: "SELECT 1".to_owned(),
            });
        }
        if sql == munio_store_pg::tenant_tx::TX_BACKEND_PID_SQL {
            return Ok(QueryResult {
                rows: vec![PgRow::new(vec![Some(self.backend_pid.to_string())])],
                command_tag: "SELECT 1".to_owned(),
            });
        }
        if sql == "BEGIN"
            || sql == TxIsolation::ReadCommitted.begin_sql()
            || sql == TxIsolation::RepeatableRead.begin_sql()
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
            if !self.in_tx || self.tx_gucs.is_empty() {
                let leaked = self.hooks.borrow().session_baseline_guc.clone();
                let cols = ContextGucStatement::ALL
                    .iter()
                    .map(|stmt| match &leaked {
                        Some((name, val)) if name == stmt.guc_name() => Some(val.clone()),
                        _ => Some(String::new()),
                    })
                    .collect();
                return Ok(QueryResult {
                    rows: vec![PgRow::new(cols)],
                    command_tag: "SELECT 1".to_owned(),
                });
            }
            if let Some((k, v)) = self
                .hooks
                .borrow_mut()
                .tamper_guc_before_commit_reread
                .take()
            {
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
    let mut conn = MockRlsConn::verified(Arc::clone(&shared), RuntimeRole::App)?;
    let ta = tenant_a()?;
    let tb = tenant_b()?;
    let ctx_a = resolved_context_for(&ta, "req-a")?;
    let ctx_b = resolved_context_for(&tb, "req-b")?;
    let act = action_write()?;

    // Transaction 1 on tenant A inserts a receipt.
    {
        let mut tx = TenantTx::begin(
            &mut conn,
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
            &ctx_b,
            &act,
            None,
            &salt_bytes(0x22),
            TxIsolation::ReadCommitted,
        )?;
        let res = tx.execute(
            QueryTemplate::ListReceipts,
            &[Some(tb.as_str()), Some("0"), Some("100")],
        )?;
        assert!(res.rows.is_empty());
        // Client-side defense-in-depth rejects querying a different tenant's UUID inside tenant B's
        // transaction before dispatching to PostgreSQL.
        let cross = tx.execute(
            QueryTemplate::ListReceipts,
            &[Some(ta.as_str()), Some("0"), Some("100")],
        );
        assert!(matches!(cross, Err(PgStoreError::InvalidInput(_))));
        let _ = tx.commit()?;
    }

    // Even if the client-side check were bypassed on a raw connection with tenant B's 8 GUCs
    // bound, server-side RLS independently filters tenant A's rows to zero.
    {
        let mut raw_b = MockRlsConn::new(Arc::clone(&shared), RuntimeRole::App);
        let bindings = ctx_b.context_guc_bindings(&act, None)?;
        let _ = raw_b.query_simple("BEGIN")?;
        for (stmt, val) in &bindings {
            let _ = raw_b.query_params(stmt.sql(), &[Some(val.as_str())])?;
        }
        let salt_hex = encode_hex_lower(&salt_bytes(0x23));
        let ctx_dig = compute_salted_context_digest(&salt_hex, &bindings)?;
        let cross_raw = raw_b.query_params(
            QueryTemplate::ListReceipts.sql(),
            &[
                Some(ctx_dig.as_str()),
                Some(salt_hex.as_str()),
                Some("1"),
                Some("0000000000000000000000000000000000000000000000000000000000000000"),
                Some("raw-rls-probe"),
                Some(ta.as_str()),
                Some("0"),
                Some("100"),
            ],
        )?;
        assert!(cross_raw.rows.is_empty());
        let _ = raw_b.query_simple("ROLLBACK")?;
    }

    // Stale non-empty baseline on ANY of the 8 munio.* GUCs poisons connection before BEGIN.
    conn.connection().hooks.borrow_mut().session_baseline_guc =
        Some(("munio.principal_id".to_owned(), "stale-actor".to_owned()));
    let err = TenantTx::begin(
        &mut conn,
        &ctx_b,
        &act,
        None,
        &salt_bytes(0x33),
        TxIsolation::ReadCommitted,
    )
    .err()
    .ok_or_else(|| PgStoreError::InvalidInput("expected baseline failure".to_owned()))?;
    assert!(matches!(
        err,
        PgStoreError::NonEmptySessionBaseline {
            guc_name: "munio.principal_id",
            ..
        }
    ));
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
        let mut conn = MockRlsConn::verified(Arc::clone(&shared), RuntimeRole::App)?;
        let mut tx = TenantTx::begin(
            &mut conn,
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
        let after = tx.execute(
            QueryTemplate::ListReceipts,
            &[Some(ta.as_str()), Some("0"), Some("100")],
        )?;
        assert!(after.rows.is_empty());
        tx.release_savepoint("sp_after_bind")?;
        let _ = tx.commit()?;
    }

    // 2. Pre-binding savepoint rollback fails closed and poisons the connection.
    {
        let mut conn = MockRlsConn::verified(Arc::clone(&shared), RuntimeRole::App)?;
        let mut tx = TenantTx::begin(
            &mut conn,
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

    // 3. Dropping an active TenantTx without commit/rollback rolls back, records audit sink
    //    entries, and poisons the connection.
    {
        let mut conn = MockRlsConn::verified(Arc::clone(&shared), RuntimeRole::App)?;
        let sink = GuardAuditSink::new();
        {
            let mut tx = TenantTx::begin_with_audit_sink(
                &mut conn,
                &ctx_a,
                &act,
                None,
                &salt_bytes(0x43),
                TxIsolation::Serializable,
                Some(&sink),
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
        assert_eq!(sink.snapshot()?.len(), 1);
        let db = shared
            .lock()
            .map_err(|_| PgStoreError::ConnectionPoisoned)?;
        assert!(db.committed.receipts.is_empty());
    }

    // 4. Role enforcement across all runtime roles.
    {
        let mut resolver_conn = MockRlsConn::verified(Arc::clone(&shared), RuntimeRole::Resolver)?;
        let err = TenantTx::begin(
            &mut resolver_conn,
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
            let mut ro_conn = MockRlsConn::verified(Arc::clone(&shared), readonly_role)?;
            let mut tx = TenantTx::begin(
                &mut ro_conn,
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

        // WorkerRetention is denied INSERT on durable_receipts and UPDATE on tenants, and
        // permitted DELETE on outbox_events and idempotency_outcomes.
        let mut ret_conn =
            MockRlsConn::verified(Arc::clone(&shared), RuntimeRole::WorkerRetention)?;
        let mut tx = TenantTx::begin(
            &mut ret_conn,
            &ctx_a,
            &act,
            None,
            &salt_bytes(0x46),
            TxIsolation::ReadCommitted,
        )?;
        let dig = sha512(0x44).to_hex();
        assert!(matches!(
            tx.execute(
                QueryTemplate::InsertReceipt,
                &[Some(ta.as_str()), Some("rcpt-ret"), Some("1"), Some(&dig)],
            ),
            Err(PgStoreError::RoleOperationDenied {
                role: RuntimeRole::WorkerRetention,
                ..
            })
        ));
        assert!(matches!(
            tx.execute(
                QueryTemplate::UpdateTenantLifecycle,
                &[Some(ta.as_str()), Some("suspended"), Some("1")],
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

    // 5. UpdateTenantLifecycle enforces optimistic revision CAS (`WHERE revision = $8`) and
    //    returns the incremented revision only on match.
    {
        shared
            .lock()
            .map_err(|_| PgStoreError::ConnectionPoisoned)?
            .committed
            .tenants
            .insert(
                ta.as_str().to_owned(),
                ("tenant-a".to_owned(), "active".to_owned(), None, 1),
            );
        let mut conn = MockRlsConn::verified(Arc::clone(&shared), RuntimeRole::App)?;
        let mut tx = TenantTx::begin(
            &mut conn,
            &ctx_a,
            &act,
            None,
            &salt_bytes(0x47),
            TxIsolation::Serializable,
        )?;
        let stale = tx.execute(
            QueryTemplate::UpdateTenantLifecycle,
            &[Some(ta.as_str()), Some("suspended"), Some("99")],
        )?;
        assert!(stale.rows.is_empty());
        let ok = tx.execute(
            QueryTemplate::UpdateTenantLifecycle,
            &[Some(ta.as_str()), Some("suspended"), Some("1")],
        )?;
        assert_eq!(ok.rows.len(), 1);
        assert_eq!(ok.rows[0].get_u64(0)?, 2);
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

    // 1. Mid-tx GUC tampering caught in-band by munio_guc_guard (MU001) -> records entry in
    //    durable GuardAuditSink AND poisons connection.
    {
        let mut conn = MockRlsConn::verified(Arc::clone(&shared), RuntimeRole::App)?;
        conn.connection()
            .hooks
            .borrow_mut()
            .tamper_guc_before_next_exec =
            Some(("munio.tenant_id".to_owned(), tb.as_str().to_owned()));
        let sink = GuardAuditSink::new();
        let mut tx = TenantTx::begin_with_audit_sink(
            &mut conn,
            &ctx_a,
            &act,
            None,
            &salt_bytes(0x51),
            TxIsolation::ReadCommitted,
            Some(&sink),
        )?;
        assert!(matches!(
            tx.execute(
                QueryTemplate::ListReceipts,
                &[Some(ta.as_str()), Some("0"), Some("100")],
            ),
            Err(PgStoreError::InBandGuardMismatch { .. })
        ));
        drop(tx);
        assert_eq!(conn.health(), ConnectionHealth::Poisoned);
        assert_eq!(sink.snapshot()?.len(), 1);
    }

    // 2. Tampering before COMMIT caught by pre-commit 8-GUC re-read -> emits GucRebindAlert.
    {
        let mut conn = MockRlsConn::verified(Arc::clone(&shared), RuntimeRole::App)?;
        conn.connection()
            .hooks
            .borrow_mut()
            .tamper_guc_before_commit_reread =
            Some(("munio.policy_revision".to_owned(), "999".to_owned()));
        let mut tx = TenantTx::begin(
            &mut conn,
            &ctx_a,
            &act,
            None,
            &salt_bytes(0x52),
            TxIsolation::ReadCommitted,
        )?;
        let _ = tx.execute(
            QueryTemplate::ListReceipts,
            &[Some(ta.as_str()), Some("0"), Some("100")],
        )?;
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
    let mut conn = MockRlsConn::verified(Arc::clone(&shared_clean), RuntimeRole::App)?;
    let mut tx = TenantTx::begin(
        &mut conn,
        &ctx_a,
        &act,
        None,
        &salt_bytes(0x53),
        TxIsolation::ReadCommitted,
    )?;
    let _ = tx.execute(
        QueryTemplate::ListReceipts,
        &[Some(ta.as_str()), Some("0"), Some("100")],
    )?;
    let xid = tx.virtual_xid().to_owned();
    let expected_journal: Vec<GuardJournalEntry> = tx.commit()?;

    let mut server_logs = shared_clean
        .lock()
        .map_err(|_| PgStoreError::ConnectionPoisoned)?
        .guard_logs
        .clone();
    assert!(reconcile_guard_journal(&expected_journal, &server_logs).is_empty());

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
fn monotonic_floor_store_anchor_first_crash_replay_and_persistent_fencing()
-> Result<(), PgStoreError> {
    let shared = Arc::new(Mutex::new(SharedDb::default()));
    let ta = tenant_a()?;
    let ctx_a = PgStoreContext::new(
        RuntimeRole::App,
        resolved_context_for(&ta, "req-floor")?,
        action_write()?,
        None,
        salt_bytes(0x61),
    )?;
    let mut store = PgMonotonicFloorStore::try_new(
        MockRlsConn::verified(Arc::clone(&shared), RuntimeRole::App)?,
        ctx_a.clone(),
    )?;

    assert_eq!(store.current_floor(&ta)?, None);
    assert!(!store.is_execution_fenced()?);

    // Anchor-first: non-Committed anchor outcomes NEVER mutate PostgreSQL.
    let cp1 = FloorCheckpoint {
        tenant_id: ta.clone(),
        epoch: 1,
        state_digest: sha512(0x01),
    };
    let pending1 = store.prepare_advance(&cp1, 7, 1)?;
    let conflict_ack = AnchorAckState::asserted_verified(AnchorAckRecord::asserted_verified(
        ta.clone(),
        7,
        1,
        1,
        sha512(0xFF),
    ));
    let mismatch_ack = AnchorAckState::asserted_verified(AnchorAckRecord::asserted_verified(
        ta.clone(),
        99,
        1,
        1,
        sha512(0x01),
    ));
    for (ack, expected) in [
        (AnchorAckState::absent(), AdvanceOutcome::Pending),
        (AnchorAckState::uncertain(), AdvanceOutcome::Unknown),
        (conflict_ack, AdvanceOutcome::Conflict),
        (mismatch_ack, AdvanceOutcome::Mismatch),
    ] {
        let out = store.commit_anchored_advance(&pending1, &ack)?;
        assert_eq!(out, expected);
        assert_eq!(store.current_floor(&ta)?, None);
    }

    // Committed anchor acknowledgement persists epoch 1 in SERIALIZABLE TenantTx.
    let ack1 = AnchorAckState::asserted_verified(AnchorAckRecord::asserted_verified(
        ta.clone(),
        7,
        1,
        1,
        sha512(0x01),
    ));
    assert_eq!(
        store.commit_anchored_advance(&pending1, &ack1)?,
        AdvanceOutcome::Committed
    );
    assert_eq!(store.current_floor(&ta)?, Some(cp1.clone()));

    // Idempotent anchored reconciliation: re-committing the exact already-persisted (epoch, digest)
    // succeeds cleanly, while a conflicting digest for epoch 1 is rejected.
    assert_eq!(
        store.commit_anchored_advance(&pending1, &ack1)?,
        AdvanceOutcome::Committed
    );
    let pending1_bad = PendingAdvance {
        tenant_id: ta.clone(),
        trust_root_id: 7,
        role_id: 1,
        sequence: 1,
        checkpoint_digest: sha512(0xEE),
    };
    let ack1_bad = AnchorAckState::asserted_verified(AnchorAckRecord::asserted_verified(
        ta.clone(),
        7,
        1,
        1,
        sha512(0xEE),
    ));
    assert!(matches!(
        store.commit_anchored_advance(&pending1_bad, &ack1_bad),
        Err(PgStoreError::ConflictingDuplicate {
            kind: "trust_floor_version",
            ..
        })
    ));

    // Crash cutpoint simulation: epoch 2 acknowledged by anchor.
    // First test persistent 40001 exceeding MAX_SERIALIZATION_RETRIES -> returns SerializationConflict.
    let cp2 = FloorCheckpoint {
        tenant_id: ta.clone(),
        epoch: 2,
        state_digest: sha512(0x02),
    };
    let pending2 = store.prepare_advance(&cp2, 7, 1)?;
    let ack2 = AnchorAckState::asserted_verified(AnchorAckRecord::asserted_verified(
        ta.clone(),
        7,
        1,
        2,
        sha512(0x02),
    ));

    let exhaust_conn = MockRlsConn::verified(Arc::clone(&shared), RuntimeRole::App)?;
    exhaust_conn
        .connection()
        .hooks
        .borrow_mut()
        .fail_floor_inserts_remaining = MAX_SERIALIZATION_RETRIES + 1;
    exhaust_conn
        .connection()
        .hooks
        .borrow_mut()
        .fail_floor_insert_sqlstate = Some(SQLSTATE_SERIALIZATION_FAILURE);
    let ctx_retry = PgStoreContext::new(
        RuntimeRole::App,
        resolved_context_for(&ta, "req-floor-retry")?,
        action_write()?,
        None,
        salt_bytes(0x62),
    )?;
    let mut exhaust_store = PgMonotonicFloorStore::try_new(exhaust_conn, ctx_retry.clone())?;
    assert!(matches!(
        exhaust_store.commit_anchored_advance(&pending2, &ack2),
        Err(PgStoreError::SerializationConflict)
    ));
    assert_eq!(store.current_floor(&ta)?, Some(cp1));

    // Transient single 40001 is automatically retried and succeeds on attempt 2 without poisoning.
    let transient_conn = MockRlsConn::verified(Arc::clone(&shared), RuntimeRole::App)?;
    transient_conn
        .connection()
        .hooks
        .borrow_mut()
        .fail_floor_inserts_remaining = 1;
    transient_conn
        .connection()
        .hooks
        .borrow_mut()
        .fail_floor_insert_sqlstate = Some(SQLSTATE_SERIALIZATION_FAILURE);
    let mut transient_store = PgMonotonicFloorStore::try_new(transient_conn, ctx_retry)?;
    assert_eq!(
        transient_store.commit_anchored_advance(&pending2, &ack2)?,
        AdvanceOutcome::Committed
    );
    assert_eq!(store.current_floor(&ta)?, Some(cp2));

    // Restore admission: backup is at epoch 2, anchor is at epoch 3 -> ReplayRequired persists
    // execution fence in `munio.trust_floor_restore_fences`, surviving store reconstruction!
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
    assert!(store.is_execution_fenced()?);

    // Reconstruct a brand-new store instance (simulating process restart): fence STILL holds!
    let mut restarted_store = PgMonotonicFloorStore::try_new(
        MockRlsConn::verified(Arc::clone(&shared), RuntimeRole::App)?,
        ctx_a,
    )?;
    assert_eq!(
        restarted_store.restore_fence_state()?,
        Some(RestoreFenceState {
            fenced: true,
            required_epoch: 3,
            reason: "restore_replay_required".to_owned(),
            updated_at_epoch: 2,
        })
    );
    assert!(restarted_store.is_execution_fenced()?);

    // Ordinary advance is refused while fenced.
    let cp3 = FloorCheckpoint {
        tenant_id: ta.clone(),
        epoch: 3,
        state_digest: sha512(0x03),
    };
    assert!(matches!(
        restarted_store.prepare_advance(&cp3, 7, 1),
        Err(PgStoreError::ExecutionFenced(_))
    ));

    // Complete anchored replay atomically persists epoch 3 AND lifts the fence.
    let pending3 = PendingAdvance {
        tenant_id: ta.clone(),
        trust_root_id: 7,
        role_id: 1,
        sequence: 3,
        checkpoint_digest: sha512(0x03),
    };
    let ack3 = AnchorAckState::asserted_verified(AnchorAckRecord::asserted_verified(
        ta.clone(),
        7,
        1,
        3,
        sha512(0x03),
    ));
    restarted_store.complete_anchored_replay(&pending3, &ack3)?;
    assert!(!restarted_store.is_execution_fenced()?);
    assert_eq!(restarted_store.current_floor(&ta)?, Some(cp3));

    assert!(!store.drain_journal()?.is_empty());
    assert!(!restarted_store.drain_journal()?.is_empty());
    Ok(())
}

#[test]
fn receipt_pagination_outbox_leases_and_idempotency_enforce_contracts() -> Result<(), PgStoreError>
{
    let shared = Arc::new(Mutex::new(SharedDb::default()));
    let ta = tenant_a()?;
    let tb = tenant_b()?;

    // 1. PgDurableReceiptStore: insert -> replay -> conflict -> keyset pagination -> cross-tenant.
    let ctx_app = PgStoreContext::new(
        RuntimeRole::App,
        resolved_context_for(&ta, "req-rcpt")?,
        action_write()?,
        None,
        salt_bytes(0x71),
    )?;
    let mut rcpt_store = PgDurableReceiptStore::try_new(
        MockRlsConn::verified(Arc::clone(&shared), RuntimeRole::App)?,
        ctx_app,
    )?;
    let rid1 =
        ReceiptId::parse("rcpt-001").map_err(|e| PgStoreError::InvalidInput(e.to_string()))?;
    let rid2 =
        ReceiptId::parse("rcpt-002").map_err(|e| PgStoreError::InvalidInput(e.to_string()))?;
    let rid3 =
        ReceiptId::parse("rcpt-003").map_err(|e| PgStoreError::InvalidInput(e.to_string()))?;
    let r1 = ReceiptRecord::new(rid1.clone(), ta.clone(), 1, sha512(0x10));
    let r2 = ReceiptRecord::new(rid2.clone(), ta.clone(), 2, sha512(0x20));
    let r3 = ReceiptRecord::new(rid3.clone(), ta.clone(), 3, sha512(0x30));

    assert!(rcpt_store.append_idempotent(r1.clone())?);
    assert!(!rcpt_store.append_idempotent(r1.clone())?);
    let r1_conflict = ReceiptRecord::new(rid1.clone(), ta.clone(), 1, sha512(0x99));
    assert!(matches!(
        rcpt_store.append_idempotent(r1_conflict),
        Err(PgStoreError::ConflictingDuplicate {
            kind: "receipt",
            ..
        })
    ));
    assert!(rcpt_store.append_idempotent(r2.clone())?);
    assert!(rcpt_store.append_idempotent(r3.clone())?);

    // Keyset pagination with page size 2 yields 2 + 1 across two pages.
    let (page1, cursor1) = rcpt_store.list_receipts_page(&ta, 0, 2)?;
    assert_eq!(page1, vec![r1.clone(), r2.clone()]);
    let next_seq =
        cursor1.ok_or_else(|| PgStoreError::InvalidInput("expected cursor".to_owned()))?;
    let (page2, cursor2) = rcpt_store.list_receipts_page(&ta, next_seq, 2)?;
    assert_eq!(page2, vec![r3.clone()]);
    assert_eq!(cursor2, None);

    assert!(rcpt_store.contains(&ta, &rid1)?);
    assert_eq!(rcpt_store.list_receipts(&ta)?, vec![r1, r2, r3]);
    assert!(matches!(
        rcpt_store.contains(&tb, &rid1),
        Err(PgStoreError::InvalidInput(_))
    ));
    assert!(!rcpt_store.drain_journal()?.is_empty());

    // 2. PgOutboxStore: App enqueues, WorkerOutbox leases exclusively, wrong worker cannot
    //    mark delivered, expired lease can be reclaimed, WorkerRetention purges.
    let ctx_outbox_app = PgStoreContext::new(
        RuntimeRole::App,
        resolved_context_for(&ta, "req-ob-app")?,
        action_write()?,
        None,
        salt_bytes(0x72),
    )?;
    let mut outbox_app = PgOutboxStore::try_new(
        MockRlsConn::verified(Arc::clone(&shared), RuntimeRole::App)?,
        ctx_outbox_app,
    )?;
    let ev = NewOutboxEvent {
        tenant_id: ta.clone(),
        event_id: "evt-1".to_owned(),
        event_kind: "policy.applied".to_owned(),
        payload_digest: sha512(0x55).to_hex(),
        expires_at_unix_secs: 500,
    };
    outbox_app.enqueue(&ev)?;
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
    let mut worker_a = PgOutboxStore::try_new(
        MockRlsConn::verified(Arc::clone(&shared), RuntimeRole::WorkerOutbox)?,
        ctx_outbox_worker.clone(),
    )?;
    let mut worker_b = PgOutboxStore::try_new(
        MockRlsConn::verified(Arc::clone(&shared), RuntimeRole::WorkerOutbox)?,
        ctx_outbox_worker,
    )?;

    // Worker A leases evt-1 at t=100 for 30s (expires at t=130).
    let claimed_a = worker_a.claim_pending("worker-a", 100, 30, 10)?;
    assert_eq!(claimed_a.len(), 1);
    assert_eq!(claimed_a[0].status, OutboxEventStatus::Claimed);
    assert_eq!(claimed_a[0].claimed_by.as_deref(), Some("worker-a"));
    assert_eq!(claimed_a[0].lease_expires_at_unix_secs, Some(130));

    // Worker B cannot claim evt-1 while lease is active (t=110) nor mark it delivered.
    assert!(worker_b.claim_pending("worker-b", 110, 30, 10)?.is_empty());
    assert!(!worker_b.mark_delivered("worker-b", "evt-1")?);

    // Once lease expires (t=130), Worker B reclaims evt-1 and marks it delivered.
    let reclaimed_b = worker_b.claim_pending("worker-b", 130, 30, 10)?;
    assert_eq!(reclaimed_b.len(), 1);
    assert_eq!(reclaimed_b[0].claimed_by.as_deref(), Some("worker-b"));
    assert!(!worker_a.mark_delivered("worker-a", "evt-1")?);
    assert!(worker_b.mark_delivered("worker-b", "evt-1")?);
    assert!(!worker_b.mark_delivered("worker-b", "evt-1")?);
    assert!(worker_b.claim_pending("worker-b", 200, 30, 10)?.is_empty());

    let ctx_retention = PgStoreContext::new(
        RuntimeRole::WorkerRetention,
        resolved_context_for(&ta, "req-ret")?,
        action_write()?,
        None,
        salt_bytes(0x74),
    )?;
    let mut outbox_ret = PgOutboxStore::try_new(
        MockRlsConn::verified(Arc::clone(&shared), RuntimeRole::WorkerRetention)?,
        ctx_retention.clone(),
    )?;
    outbox_ret.purge_expired(600)?;

    // 3. PgIdempotencyStore: insert -> exact replay -> conflicting duplicate -> retention purge.
    let ctx_idem_app = PgStoreContext::new(
        RuntimeRole::App,
        resolved_context_for(&ta, "req-idem")?,
        action_write()?,
        None,
        salt_bytes(0x75),
    )?;
    let mut idem_app = PgIdempotencyStore::try_new(
        MockRlsConn::verified(Arc::clone(&shared), RuntimeRole::App)?,
        ctx_idem_app,
    )?;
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
    let mut idem_ret = PgIdempotencyStore::try_new(
        MockRlsConn::verified(Arc::clone(&shared), RuntimeRole::WorkerRetention)?,
        ctx_retention,
    )?;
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

    // VerifiedMigratorConnection installs the statically admitted canonical schema atomically,
    // while non-migrator runtime roles are rejected fail-closed before DDL execution.
    let shared = Arc::new(Mutex::new(SharedDb::default()));
    assert!(matches!(
        VerifiedMigratorConnection::establish(MockRlsConn::new(
            Arc::clone(&shared),
            RuntimeRole::App
        )),
        Err(PgStoreError::AuthenticationFailed(_))
    ));
    let mut migrator_conn = VerifiedMigratorConnection::establish(MockRlsConn::migrator(shared))?;
    let installed = install_admitted_schema(&mut migrator_conn)?;
    assert_eq!(installed.full_ddl(), schema.full_ddl());

    // Fail-closed guard log parsing surfaces corrupted guard log lines during reconciliation.
    let malformed_line = "{\"error_severity\":\"LOG\",\"message\":\"munio_guc_guard pid=4242 xid=not-hex seq=1 ctx=bad arg=bad\"}";
    let violations = parse_and_reconcile_guard_logs(&[], &[malformed_line]);
    assert!(matches!(
        violations.as_slice(),
        [GuardReconciliationViolation::MalformedGuardLogLine { line_number: 1, .. }]
    ));
    Ok(())
}

/// Live PostgreSQL 15–19 conformance test verifying:
/// - version floor enforcement and statement-pooling probe
/// - canonical DDL installation with non-superuser, non-owner SCRAM-SHA-256 runtime roles
/// - live `verify_installed_catalog_rls_posture` catalog verification
/// - real `PgMonotonicFloorStore`, `PgDurableReceiptStore`, `PgOutboxStore`, and
///   `PgIdempotencyStore` lifecycles across separate runtime roles (`munio_app`,
///   `munio_worker_outbox`, `munio_worker_retention`)
/// - cross-tenant RLS isolation and live `MU001` in-band `munio_guc_guard` rejection
/// - 1-to-1 reconciliation of application `GuardJournalEntry` records against PostgreSQL server
///   logs (`MUNIO_TEST_PG_LOG_PATH`) parsed by `parse_guard_log_line`.
#[cfg(unix)]
#[test]
#[ignore = "requires disposable live PostgreSQL 15-19 Unix socket (MUNIO_TEST_PG_SOCKET + MUNIO_ALLOW_DESTRUCTIVE_PG_TEST=1)"]
fn live_postgres_store_conformance() -> Result<(), PgStoreError> {
    use std::collections::BTreeSet;
    use std::time::Duration;

    use munio_store_pg::guc_audit::{GuardLogParseOutcome, classify_guard_log_line};
    use munio_store_pg::schema::verify_installed_catalog_rls_posture;
    use munio_store_pg::scram::{SASL_SCRAM_SHA_256_PLUS, ScramSecret};
    use munio_store_pg::wire::{
        PgBouncerMode, PgStreamConnection, PgTcpAuth, PgTimeoutStream, PgUnixAuth,
        VerifiedTlsSession, enforce_postgres_version_floor, probe_connection_pooling,
    };

    #[derive(Debug)]
    struct OpenSslTlsStream {
        child: std::process::Child,
        stdin: Option<std::process::ChildStdin>,
        stdout: std::process::ChildStdout,
    }

    impl OpenSslTlsStream {
        fn connect(addr: &str, ca_path: &str) -> Result<Self, PgStoreError> {
            use std::process::{Command, Stdio};

            let mut child = Command::new("openssl")
                .args([
                    "s_client",
                    "-quiet",
                    "-no_ign_eof",
                    "-nocommands",
                    "-connect",
                    addr,
                    "-starttls",
                    "postgres",
                    "-CAfile",
                    ca_path,
                    "-verify_return_error",
                    "-verify_hostname",
                    "localhost",
                ])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
                .map_err(|e| PgStoreError::TransportIo(format!("spawn openssl s_client: {e}")))?;
            let stdin = child.stdin.take().ok_or_else(|| {
                PgStoreError::TransportIo("openssl s_client missing piped stdin".to_owned())
            })?;
            let stdout = child.stdout.take().ok_or_else(|| {
                PgStoreError::TransportIo("openssl s_client missing piped stdout".to_owned())
            })?;
            Ok(Self {
                child,
                stdin: Some(stdin),
                stdout,
            })
        }
    }

    impl std::io::Read for OpenSslTlsStream {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.stdout.read(buf)
        }
    }

    impl std::io::Write for OpenSslTlsStream {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            match self.stdin.as_mut() {
                Some(stdin) => stdin.write(buf),
                None => Err(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "openssl s_client stdin closed",
                )),
            }
        }

        fn flush(&mut self) -> std::io::Result<()> {
            match self.stdin.as_mut() {
                Some(stdin) => stdin.flush(),
                None => Ok(()),
            }
        }
    }

    impl PgTimeoutStream for OpenSslTlsStream {
        fn set_read_timeout(&mut self, _timeout: Option<Duration>) -> std::io::Result<()> {
            Ok(())
        }

        fn set_write_timeout(&mut self, _timeout: Option<Duration>) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl Drop for OpenSslTlsStream {
        fn drop(&mut self) {
            drop(self.stdin.take());
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }

    let socket_path = std::env::var("MUNIO_TEST_PG_SOCKET")
        .unwrap_or_else(|_| "/var/run/postgresql/.s.PGSQL.5432".to_owned());
    let bootstrap_user =
        std::env::var("MUNIO_TEST_PG_USER").unwrap_or_else(|_| "postgres".to_owned());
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

    let expected_server_uid: u32 = match std::env::var("MUNIO_TEST_PG_EXPECTED_UID") {
        Ok(raw) => raw.trim().parse::<u32>().map_err(|_| {
            PgStoreError::InvalidInput(format!("invalid MUNIO_TEST_PG_EXPECTED_UID value `{raw}`"))
        })?,
        Err(_) => {
            use std::os::unix::fs::MetadataExt;
            std::fs::symlink_metadata(&socket_path)
                .map_err(|e| PgStoreError::TransportIo(e.to_string()))?
                .uid()
        }
    };

    // Negative server-custody check: mismatched expected_server_uid fails closed before startup.
    let bad_uid_res = PgStreamConnection::connect_unix_socket(
        std::path::Path::new(&socket_path),
        expected_server_uid.wrapping_add(1),
        &bootstrap_user,
        &database,
        "munio-live-bad-uid",
        PgUnixAuth::Peer,
    );
    assert!(matches!(
        bad_uid_res,
        Err(PgStoreError::AuthenticationFailed(_))
    ));

    let mut admin_conn = PgStreamConnection::connect_unix_socket(
        std::path::Path::new(&socket_path),
        expected_server_uid,
        &bootstrap_user,
        &database,
        "munio-live-bootstrap",
        PgUnixAuth::Peer,
    )?;
    let version = admin_conn.server_version().ok_or_else(|| {
        PgStoreError::WireProtocol("server did not report server_version".to_owned())
    })?;
    enforce_postgres_version_floor(version)?;
    let pool_mode = probe_connection_pooling(&mut admin_conn)?;
    assert_eq!(pool_mode, PgBouncerMode::TransactionOrSession);

    // Ephemeral printable US-ASCII test-only password with punctuation symbols, and verify that
    // non-ASCII passwords are rejected fail-closed by `ScramSecret::new`.
    let role_pw = format!(
        "munio-rls-live-!#$%-{}-{}",
        std::process::id(),
        version.major
    );
    let non_ascii_pw = format!("{role_pw}\u{00E9}");
    assert!(matches!(
        ScramSecret::new(&non_ascii_pw),
        Err(PgStoreError::AuthenticationFailed(_))
    ));

    // Reset disposable schema and create/configure the dedicated migrator role plus all 8
    // non-superuser, non-owner runtime roles.
    let _ = admin_conn.query_simple("DROP SCHEMA IF EXISTS \"munio\" CASCADE")?;
    for role_name in
        std::iter::once(MIGRATOR_ROLE_NAME).chain(RuntimeRole::ALL.iter().map(|r| r.as_str()))
    {
        let sql = format!(
            "DO $$ BEGIN \
               IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '{role_name}') THEN \
                 CREATE ROLE \"{role_name}\" LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB NOREPLICATION PASSWORD '{pw}'; \
               ELSE \
                 ALTER ROLE \"{role_name}\" LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB NOREPLICATION PASSWORD '{pw}'; \
               END IF; \
             END $$;",
            pw = role_pw
        );
        let _ = admin_conn.query_simple(&sql)?;
    }
    let grant_db_create =
        format!("GRANT CREATE ON DATABASE \"{database}\" TO \"{MIGRATOR_ROLE_NAME}\"");
    let _ = admin_conn.query_simple(&grant_db_create)?;

    let mut migrator_conn =
        VerifiedMigratorConnection::establish(PgStreamConnection::connect_unix_socket(
            std::path::Path::new(&socket_path),
            expected_server_uid,
            MIGRATOR_ROLE_NAME,
            &database,
            "munio-live-migrator",
            PgUnixAuth::ScramSha256(ScramSecret::new(&role_pw)?),
        )?)?;
    let _schema = install_admitted_schema(&mut migrator_conn)?;
    drop(migrator_conn);

    let ta = tenant_a()?;
    let tb = tenant_b()?;
    for (tid, slug) in [(&ta, "tenant-a"), (&tb, "tenant-b")] {
        let seed = format!(
            "INSERT INTO \"munio\".\"tenants\" (tenant_id, slug, lifecycle_state, msp_parent_id, revision) \
             VALUES ('{}', '{slug}', 'active', NULL, 1)",
            tid.as_str()
        );
        let _ = admin_conn.query_simple(&seed)?;
    }

    let connect_verified =
        |role: RuntimeRole| -> Result<VerifiedCatalogConnection<_>, PgStoreError> {
            let raw = PgStreamConnection::connect_unix_socket(
                std::path::Path::new(&socket_path),
                expected_server_uid,
                role.as_str(),
                &database,
                "munio-live-runtime",
                PgUnixAuth::ScramSha256(ScramSecret::new(&role_pw)?),
            )?;
            let role_conn = VerifiedRoleConnection::establish(raw, role)?;
            VerifiedCatalogConnection::verify(role_conn)
        };

    // 1. Live PostgreSQL catalog RLS verification using verified non-owner `munio_app` connection.
    let mut role_conn = VerifiedRoleConnection::establish(
        PgStreamConnection::connect_unix_socket(
            std::path::Path::new(&socket_path),
            expected_server_uid,
            RuntimeRole::App.as_str(),
            &database,
            "munio-live-catalog",
            PgUnixAuth::ScramSha256(ScramSecret::new(&role_pw)?),
        )?,
        RuntimeRole::App,
    )?;
    verify_installed_catalog_rls_posture(&mut role_conn)?;
    drop(role_conn);

    let mut clean_pids = BTreeSet::new();
    let mut clean_journal: Vec<GuardJournalEntry> = Vec::new();
    let act = action_write()?;
    let ctx_a = resolved_context_for(&ta, "live-req-a")?;
    let ctx_b = resolved_context_for(&tb, "live-req-b")?;

    // 2. Live PgMonotonicFloorStore lifecycle (advance + idempotent replay + persistent fence).
    let floor_conn = connect_verified(RuntimeRole::App)?;
    clean_pids.insert(floor_conn.backend_pid());
    let floor_ctx = PgStoreContext::new(
        RuntimeRole::App,
        ctx_a.clone(),
        act.clone(),
        None,
        salt_bytes(0x81),
    )?;
    let mut floor_store = PgMonotonicFloorStore::try_new(floor_conn, floor_ctx)?;
    let cp1 = FloorCheckpoint {
        tenant_id: ta.clone(),
        epoch: 1,
        state_digest: sha512(0x11),
    };
    let pending1 = floor_store.prepare_advance(&cp1, 7, 1)?;
    let ack1 = AnchorAckState::asserted_verified(AnchorAckRecord::asserted_verified(
        ta.clone(),
        7,
        1,
        1,
        sha512(0x11),
    ));
    assert_eq!(
        floor_store.commit_anchored_advance(&pending1, &ack1)?,
        AdvanceOutcome::Committed
    );
    assert_eq!(floor_store.current_floor(&ta)?, Some(cp1));
    assert_eq!(
        floor_store.commit_anchored_advance(&pending1, &ack1)?,
        AdvanceOutcome::Committed
    );

    let restore_read = RestoreAnchorRead::AssertedFreshVerified {
        tenant_id: ta.clone(),
        anchor_epoch: 2,
        anchor_digest: sha512(0x22),
        replay_chain: AssertedReplayChain::AssertedComplete {
            origin: AnchoredCheckpoint {
                epoch: 1,
                digest: sha512(0x11),
            },
        },
    };
    assert_eq!(
        floor_store.admit_restore(&ta, 1, &sha512(0x11), &restore_read)?,
        RestoreDecision::ReplayRequired
    );
    assert!(floor_store.is_execution_fenced()?);
    let pending2 = PendingAdvance {
        tenant_id: ta.clone(),
        trust_root_id: 7,
        role_id: 1,
        sequence: 2,
        checkpoint_digest: sha512(0x22),
    };
    let ack2 = AnchorAckState::asserted_verified(AnchorAckRecord::asserted_verified(
        ta.clone(),
        7,
        1,
        2,
        sha512(0x22),
    ));
    floor_store.complete_anchored_replay(&pending2, &ack2)?;
    assert!(!floor_store.is_execution_fenced()?);
    clean_journal.extend(floor_store.drain_journal()?);

    // 3. Live PgDurableReceiptStore + cross-tenant isolation.
    let rcpt_conn_a = connect_verified(RuntimeRole::App)?;
    clean_pids.insert(rcpt_conn_a.backend_pid());
    let mut rcpt_a = PgDurableReceiptStore::try_new(
        rcpt_conn_a,
        PgStoreContext::new(
            RuntimeRole::App,
            ctx_a.clone(),
            act.clone(),
            None,
            salt_bytes(0x82),
        )?,
    )?;
    let rid1 =
        ReceiptId::parse("live-rcpt-1").map_err(|e| PgStoreError::InvalidInput(e.to_string()))?;
    let rid2 =
        ReceiptId::parse("live-rcpt-2").map_err(|e| PgStoreError::InvalidInput(e.to_string()))?;
    assert!(rcpt_a.append_idempotent(ReceiptRecord::new(
        rid1.clone(),
        ta.clone(),
        2,
        sha512(0x31),
    ))?);
    assert!(rcpt_a.append_idempotent(ReceiptRecord::new(rid2, ta.clone(), 2, sha512(0x32),))?);
    let (first_page, first_cursor) = rcpt_a.list_receipts_page(&ta, 0, 1)?;
    assert_eq!(first_page.len(), 1);
    let (second_page, second_cursor) =
        rcpt_a.list_receipts_page(&ta, first_cursor.unwrap_or(0), 2)?;
    assert_eq!(second_page.len(), 1);
    assert_eq!(second_cursor, None);
    clean_journal.extend(rcpt_a.drain_journal()?);

    let mut tenant_b_conn = connect_verified(RuntimeRole::App)?;
    clean_pids.insert(tenant_b_conn.backend_pid());
    let mut tx_b = TenantTx::begin(
        &mut tenant_b_conn,
        &ctx_b,
        &act,
        None,
        &salt_bytes(0x83),
        TxIsolation::ReadCommitted,
    )?;
    let cross_rows = tx_b.execute(
        QueryTemplate::ListReceipts,
        &[Some(ta.as_str()), Some("0"), Some("100")],
    );
    assert!(matches!(cross_rows, Err(PgStoreError::InvalidInput(_))));
    clean_journal.extend(tx_b.commit()?);

    // Independently verify live server-side PostgreSQL RLS on a raw `munio_app` connection with
    // tenant B's 8 GUCs bound (bypassing `TenantTx`'s client-side tenant-arg check).
    {
        let mut rls_probe_conn = PgStreamConnection::connect_unix_socket(
            std::path::Path::new(&socket_path),
            expected_server_uid,
            RuntimeRole::App.as_str(),
            &database,
            "munio-live-rls-probe",
            PgUnixAuth::ScramSha256(ScramSecret::new(&role_pw)?),
        )?;
        let _ = rls_probe_conn.query_simple("BEGIN")?;
        for (stmt, val) in ctx_b.context_guc_bindings(&act, None)? {
            let _ = rls_probe_conn.query_params(stmt.sql(), &[Some(val.as_str())])?;
        }
        let live_rls_count = rls_probe_conn.query_params(
            "SELECT count(*)::text FROM \"munio\".\"durable_receipts\" WHERE tenant_id = $1::uuid",
            &[Some(ta.as_str())],
        )?;
        assert_eq!(live_rls_count.rows.len(), 1);
        assert_eq!(live_rls_count.rows[0].get_str(0)?, "0");
        let _ = rls_probe_conn.query_simple("ROLLBACK")?;
    }

    // 4. Live PgOutboxStore across munio_app -> munio_worker_outbox -> munio_worker_retention.
    let ob_app_conn = connect_verified(RuntimeRole::App)?;
    clean_pids.insert(ob_app_conn.backend_pid());
    let mut ob_app = PgOutboxStore::try_new(
        ob_app_conn,
        PgStoreContext::new(
            RuntimeRole::App,
            ctx_a.clone(),
            act.clone(),
            None,
            salt_bytes(0x84),
        )?,
    )?;
    for (evt_id, digest_byte) in [
        ("live-evt-z", 0x41u8),
        ("live-evt-b", 0x42u8),
        ("live-evt-a", 0x43u8),
    ] {
        ob_app.enqueue(&NewOutboxEvent {
            tenant_id: ta.clone(),
            event_id: evt_id.to_owned(),
            event_kind: "policy.applied".to_owned(),
            payload_digest: sha512(digest_byte).to_hex(),
            expires_at_unix_secs: 500,
        })?;
    }
    clean_journal.extend(ob_app.drain_journal()?);

    let ob_wk_conn = connect_verified(RuntimeRole::WorkerOutbox)?;
    clean_pids.insert(ob_wk_conn.backend_pid());
    let mut ob_wk = PgOutboxStore::try_new(
        ob_wk_conn,
        PgStoreContext::new(
            RuntimeRole::WorkerOutbox,
            ctx_a.clone(),
            act.clone(),
            None,
            salt_bytes(0x85),
        )?,
    )?;
    let claimed = ob_wk.claim_pending("live-worker-1", 100, 30, 5)?;
    let claimed_ids: Vec<&str> = claimed.iter().map(|r| r.event_id.as_str()).collect();
    assert_eq!(claimed_ids, vec!["live-evt-a", "live-evt-b", "live-evt-z"]);
    assert!(!ob_wk.mark_delivered("other-worker", "live-evt-a")?);
    for evt_id in ["live-evt-a", "live-evt-b", "live-evt-z"] {
        assert!(ob_wk.mark_delivered("live-worker-1", evt_id)?);
    }
    clean_journal.extend(ob_wk.drain_journal()?);

    let ret_conn = connect_verified(RuntimeRole::WorkerRetention)?;
    clean_pids.insert(ret_conn.backend_pid());
    let mut ob_ret = PgOutboxStore::try_new(
        ret_conn,
        PgStoreContext::new(
            RuntimeRole::WorkerRetention,
            ctx_a.clone(),
            act.clone(),
            None,
            salt_bytes(0x86),
        )?,
    )?;
    ob_ret.purge_expired(600)?;
    clean_journal.extend(ob_ret.drain_journal()?);

    // 5. Live PgIdempotencyStore across munio_app + munio_worker_retention.
    let idem_app_conn = connect_verified(RuntimeRole::App)?;
    clean_pids.insert(idem_app_conn.backend_pid());
    let mut idem_app = PgIdempotencyStore::try_new(
        idem_app_conn,
        PgStoreContext::new(
            RuntimeRole::App,
            ctx_a.clone(),
            act.clone(),
            None,
            salt_bytes(0x87),
        )?,
    )?;
    let idem_rec = IdempotencyOutcomeRecord {
        tenant_id: ta.clone(),
        idempotency_key: "live-idem-1".to_owned(),
        request_digest: sha512(0x51).to_hex(),
        response_digest: sha512(0x52).to_hex(),
        expires_at_unix_secs: 400,
    };
    assert!(idem_app.record_idempotent(&idem_rec)?);
    assert!(!idem_app.record_idempotent(&idem_rec)?);
    clean_journal.extend(idem_app.drain_journal()?);

    let idem_ret_conn = connect_verified(RuntimeRole::WorkerRetention)?;
    clean_pids.insert(idem_ret_conn.backend_pid());
    let mut idem_ret = PgIdempotencyStore::try_new(
        idem_ret_conn,
        PgStoreContext::new(
            RuntimeRole::WorkerRetention,
            ctx_a,
            act,
            None,
            salt_bytes(0x88),
        )?,
    )?;
    idem_ret.purge_expired(500)?;
    clean_journal.extend(idem_ret.drain_journal()?);

    // 6. Live MU001 in-band guard mismatch verification on a dedicated raw `munio_app` connection
    //    (proves both 0-row/RLS-filtered SELECT and 0-row/RLS-filtered UPDATE unconditionally execute
    //    `munio_guc_guard` via InitPlan gating rather than skipping CTE `g`).
    let mut mu001_conn = PgStreamConnection::connect_unix_socket(
        std::path::Path::new(&socket_path),
        expected_server_uid,
        RuntimeRole::App.as_str(),
        &database,
        "munio-live-mu001-probe",
        PgUnixAuth::ScramSha256(ScramSecret::new(&role_pw)?),
    )?;
    let mu001_pid = mu001_conn.backend_pid();
    let bogus_digest = "0".repeat(64);
    let mu001_salt = "0123456789abcdef0123456789abcdef";
    let _ = mu001_conn.query_simple("BEGIN")?;
    let mu001_select_res = mu001_conn.query_params(
        QueryTemplate::SelectTenantById.sql(),
        &[
            Some(bogus_digest.as_str()),
            Some(mu001_salt),
            Some("1"),
            Some(bogus_digest.as_str()),
            Some("00000000000000000000000000000001"),
            Some(ta.as_str()),
        ],
    );
    assert!(
        matches!(
            mu001_select_res,
            Err(PgStoreError::ServerError { ref sqlstate, ref message, .. })
                if sqlstate == SQLSTATE_GUC_GUARD_MISMATCH
                    && message.contains("munio_guc_guard context digest mismatch")
        ),
        "expected live MU001 digest mismatch on 0-row SELECT, got {mu001_select_res:?}"
    );
    let _ = mu001_conn.query_simple("ROLLBACK");

    let _ = mu001_conn.query_simple("BEGIN")?;
    let mu001_update_res = mu001_conn.query_params(
        QueryTemplate::UpdateTenantLifecycle.sql(),
        &[
            Some(bogus_digest.as_str()),
            Some(mu001_salt),
            Some("2"),
            Some(bogus_digest.as_str()),
            Some("00000000000000000000000000000002"),
            Some(ta.as_str()),
            Some("suspended"),
            Some("99"),
        ],
    );
    assert!(
        matches!(
            mu001_update_res,
            Err(PgStoreError::ServerError { ref sqlstate, ref message, .. })
                if sqlstate == SQLSTATE_GUC_GUARD_MISMATCH
                    && message.contains("munio_guc_guard context digest mismatch")
        ),
        "expected live MU001 digest mismatch on 0-row UPDATE, got {mu001_update_res:?}"
    );
    let _ = mu001_conn.query_simple("ROLLBACK");

    // Malformed non-hex guard salt must be rejected before RAISE LOG (so log count stays 2).
    let _ = mu001_conn.query_simple("BEGIN")?;
    let mu001_invalid_arg_res = mu001_conn.query_params(
        QueryTemplate::SelectTenantById.sql(),
        &[
            Some(bogus_digest.as_str()),
            Some("live-mu001-salt"),
            Some("3"),
            Some(bogus_digest.as_str()),
            Some("00000000000000000000000000000003"),
            Some(ta.as_str()),
        ],
    );
    assert!(
        matches!(
            mu001_invalid_arg_res,
            Err(PgStoreError::ServerError { ref sqlstate, ref message, .. })
                if sqlstate == SQLSTATE_GUC_GUARD_MISMATCH
                    && message.contains("munio_guc_guard invalid canonical argument")
        ),
        "expected live MU001 invalid canonical argument rejection, got {mu001_invalid_arg_res:?}"
    );
    let _ = mu001_conn.query_simple("ROLLBACK");

    // 7. Reconcile every application GuardJournalEntry 1-to-1 against PostgreSQL structured
    //    jsonlog/csvlog server logs (`MUNIO_TEST_PG_LOG_PATH`).
    let require_live = std::env::var("MUNIO_REQUIRE_LIVE_PG")
        .ok()
        .is_some_and(|v| matches!(v.trim(), "1" | "true" | "TRUE"));
    if let Ok(log_path) = std::env::var("MUNIO_TEST_PG_LOG_PATH") {
        let mut matched_logs = Vec::new();
        let mut mu001_log_count = 0usize;
        for _ in 0..30 {
            if let Ok(contents) = std::fs::read_to_string(&log_path) {
                matched_logs.clear();
                mu001_log_count = 0;
                for line in contents.lines() {
                    match classify_guard_log_line(line) {
                        GuardLogParseOutcome::Ignored => {}
                        GuardLogParseOutcome::GuardRecord(rec) => {
                            if clean_pids.contains(&rec.backend_pid) {
                                matched_logs.push(rec);
                            } else if rec.backend_pid == mu001_pid {
                                mu001_log_count += 1;
                            }
                        }
                        GuardLogParseOutcome::Malformed(reason) => {
                            return Err(PgStoreError::WireProtocol(format!(
                                "malformed munio_guc_guard log line in {log_path}: {reason}"
                            )));
                        }
                    }
                }
                if matched_logs.len() >= clean_journal.len() && mu001_log_count >= 2 {
                    break;
                }
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        assert_eq!(
            mu001_log_count, 2,
            "expected exactly 2 MU001 probe log records (0-row SELECT + 0-row UPDATE) for backend_pid={mu001_pid} in {log_path}"
        );
        assert_eq!(
            matched_logs.len(),
            clean_journal.len(),
            "expected exact 1-to-1 guard log count for clean transactions"
        );
        let violations = reconcile_guard_journal(&clean_journal, &matched_logs);
        assert!(
            violations.is_empty(),
            "live PG guard log reconciliation failed: {violations:?}"
        );
    } else if require_live {
        return Err(PgStoreError::InvalidInput(
            "MUNIO_TEST_PG_LOG_PATH must be set when MUNIO_REQUIRE_LIVE_PG=1".to_owned(),
        ));
    }

    // 8. Live TLS 1.3 + SCRAM-SHA-256-PLUS (`tls-server-end-point` channel binding) verification
    //    against live PostgreSQL, plus negative tampered-binding rejection.
    match (
        std::env::var("MUNIO_TEST_PG_TLS_ADDR"),
        std::env::var("MUNIO_TEST_PG_TLS_CA_PATH"),
        std::env::var("MUNIO_TEST_PG_TLS_SERVER_DER_PATH"),
    ) {
        (Ok(tls_addr), Ok(ca_path), Ok(server_der_path)) => {
            let server_der = std::fs::read(&server_der_path)
                .map_err(|e| PgStoreError::TransportIo(format!("read {server_der_path}: {e}")))?;
            let end_point = try_sha256(&server_der)
                .map_err(|e| PgStoreError::WireProtocol(format!("sha256 server der: {e}")))?
                .as_bytes()
                .to_vec();

            let tls_stream = OpenSslTlsStream::connect(&tls_addr, &ca_path)?;
            let mut tls_conn = PgStreamConnection::from_verified_tls_stream(
                VerifiedTlsSession::from_connector_attestation(
                    tls_stream,
                    "localhost",
                    false,
                    Some(end_point),
                )?,
                RuntimeRole::App.as_str(),
                &database,
                "munio-live-tls-plus",
                PgTcpAuth::scram_sha256(ScramSecret::new(&role_pw)?),
            )?;
            assert_eq!(
                tls_conn.negotiated_sasl_mechanism(),
                Some(SASL_SCRAM_SHA_256_PLUS)
            );
            let ssl_check = tls_conn.query_simple(
                "SELECT ssl::text FROM pg_catalog.pg_stat_ssl WHERE pid = pg_catalog.pg_backend_pid()",
            )?;
            assert_eq!(ssl_check.rows.len(), 1);
            assert!(ssl_check.rows[0].get_bool(0)?);
            drop(tls_conn);

            // Tampered `tls-server-end-point` bytes must be rejected by live PostgreSQL.
            let bad_stream = OpenSslTlsStream::connect(&tls_addr, &ca_path)?;
            let bad_res = PgStreamConnection::from_verified_tls_stream(
                VerifiedTlsSession::from_connector_attestation(
                    bad_stream,
                    "localhost",
                    false,
                    Some(vec![0xFFu8; 32]),
                )?,
                RuntimeRole::App.as_str(),
                &database,
                "munio-live-tls-plus-bad",
                PgTcpAuth::scram_sha256(ScramSecret::new(&role_pw)?),
            );
            assert!(
                matches!(
                    bad_res,
                    Err(PgStoreError::AuthenticationFailed(_))
                        | Err(PgStoreError::ServerError { .. })
                ),
                "expected tampered SCRAM-SHA-256-PLUS channel binding to fail, got {bad_res:?}"
            );
        }
        _ if require_live => {
            return Err(PgStoreError::InvalidInput(
                "MUNIO_TEST_PG_TLS_ADDR, MUNIO_TEST_PG_TLS_CA_PATH, and MUNIO_TEST_PG_TLS_SERVER_DER_PATH must be set when MUNIO_REQUIRE_LIVE_PG=1".to_owned(),
            ));
        }
        _ => {}
    }

    Ok(())
}

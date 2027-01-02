//! PostgreSQL persistence stores built exclusively on [`TenantTx`] and catalog-verified
//! [`VerifiedCatalogConnection`] instances:
//! - [`PgMonotonicFloorStore`] implementing [`FloorReader`] with anchor-first two-phase
//!   verification via [`munio_kernel::trust::commit_advance`], bounded `SERIALIZABLE` retry,
//!   idempotent anchored reconciliation, and persistent restore-admission execution fencing in
//!   `munio.trust_floor_restore_fences`.
//! - [`PgDurableReceiptStore`] implementing [`DurableReceiptStore`] with tenant-scoped idempotent
//!   replay, conflicting-duplicate rejection, and keyset pagination.
//! - [`PgOutboxStore`] with atomic `FOR UPDATE OF o SKIP LOCKED` lease claiming, expiry reclaim,
//!   and lease-owner-verified delivery acknowledgement.
//! - [`PgIdempotencyStore`] enforcing runtime role boundaries and bounded `SERIALIZABLE` retry.

use std::sync::Mutex;

use munio_contracts::digest::Sha512Digest;
use munio_contracts::ids::TenantId;
use munio_contracts::ports::{
    AnchorAckState, DurableReceiptStore, FloorCheckpoint, FloorReader, PendingAdvance, ReceiptId,
    ReceiptRecord,
};
use munio_kernel::trust::{
    AdvanceOutcome, RestoreAnchorRead, RestoreDecision, commit_advance, evaluate_trust_floor,
    restore_admission,
};
use munio_tenancy::hierarchy::OrgUnitId;
use munio_tenancy::identity::{ActionScope, ResolvedTenantContext};

use crate::error::{PgStoreError, SQLSTATE_UNIQUE_VIOLATION};
use crate::guc_audit::{GuardAuditSink, GuardJournalEntry};
use crate::roles::RuntimeRole;
use crate::schema::VerifiedCatalogConnection;
use crate::tenant_tx::{
    InternalQueryTemplate, MAX_GUARD_SALT_LEN, MIN_GUARD_SALT_LEN, QueryTemplate, TenantTx,
    TxIsolation,
};
use crate::wire::PgConnection;

/// Maximum bounded retries for `SERIALIZABLE` (`40001`) transactions inside store operations.
pub const MAX_SERIALIZATION_RETRIES: usize = 3;

/// Default page size used when scanning receipts via [`DurableReceiptStore::list_receipts`].
pub const DEFAULT_RECEIPT_PAGE_SIZE: u32 = 256;

/// Hard maximum page size admitted by [`PgDurableReceiptStore::list_receipts_page`].
pub const MAX_RECEIPT_PAGE_SIZE: u32 = 1_000;

/// Hard maximum number of pages scanned by [`DurableReceiptStore::list_receipts`].
pub const MAX_RECEIPT_SCAN_PAGES: usize = 1_000;

/// Redacting, zeroizing wrapper around a transaction guard salt.
#[derive(Clone)]
struct GuardSalt(Vec<u8>);

impl GuardSalt {
    fn as_slice(&self) -> &[u8] {
        &self.0
    }
}

impl core::fmt::Debug for GuardSalt {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl Drop for GuardSalt {
    fn drop(&mut self) {
        crate::scram::scrub_bytes(&mut self.0);
        self.0.clear();
    }
}

/// Validated execution context passed to PostgreSQL stores for opening [`TenantTx`] instances.
#[derive(Debug, Clone)]
pub struct PgStoreContext {
    role: RuntimeRole,
    resolved: ResolvedTenantContext,
    action: ActionScope,
    target_org_unit: Option<OrgUnitId>,
    guard_salt: GuardSalt,
}

impl PgStoreContext {
    /// Construct a validated store execution context.
    ///
    /// # Errors
    ///
    /// Returns [`PgStoreError::RoleOperationDenied`] if `role` is not a tenant runtime role,
    /// [`PgStoreError::InvalidGuardSalt`] if `guard_salt` is outside `16..=64` non-zero bytes, or
    /// [`PgStoreError::TenancyScope`] if `resolved` does not authorize `(action, target_org_unit)`.
    pub fn new(
        role: RuntimeRole,
        resolved: ResolvedTenantContext,
        action: ActionScope,
        target_org_unit: Option<OrgUnitId>,
        guard_salt: Vec<u8>,
    ) -> Result<Self, PgStoreError> {
        if !role.is_tenant_runtime_role() {
            return Err(PgStoreError::RoleOperationDenied {
                role,
                operation: "store_context_new",
            });
        }
        if !(MIN_GUARD_SALT_LEN..=MAX_GUARD_SALT_LEN).contains(&guard_salt.len())
            || guard_salt.iter().all(|&b| b == 0)
        {
            return Err(PgStoreError::InvalidGuardSalt);
        }
        resolved.ensure_authorized_scope(&action, target_org_unit.as_ref())?;
        Ok(Self {
            role,
            resolved,
            action,
            target_org_unit,
            guard_salt: GuardSalt(guard_salt),
        })
    }

    /// Return the authenticated runtime role.
    #[must_use]
    pub const fn role(&self) -> RuntimeRole {
        self.role
    }

    /// Return the bound tenant identifier.
    #[must_use]
    pub const fn tenant_id(&self) -> &TenantId {
        self.resolved.tenant_id()
    }

    fn begin_tx<'conn, C: PgConnection>(
        &self,
        conn: &'conn mut VerifiedCatalogConnection<C>,
        isolation: TxIsolation,
        audit_sink: &'conn GuardAuditSink,
    ) -> Result<TenantTx<'conn, C>, PgStoreError> {
        if conn.role() != self.role {
            return Err(PgStoreError::RolePostureViolation {
                expected_role: self.role,
                reason: format!(
                    "verified connection role `{}` does not match store context role `{}`",
                    conn.role().as_str(),
                    self.role.as_str()
                ),
            });
        }
        TenantTx::begin_with_audit_sink(
            conn,
            &self.resolved,
            &self.action,
            self.target_org_unit.as_ref(),
            self.guard_salt.as_slice(),
            isolation,
            Some(audit_sink),
        )
    }
}

fn verify_conn_role<C: PgConnection>(
    conn: &VerifiedCatalogConnection<C>,
    ctx: &PgStoreContext,
) -> Result<(), PgStoreError> {
    if conn.role() != ctx.role() {
        return Err(PgStoreError::RolePostureViolation {
            expected_role: ctx.role(),
            reason: format!(
                "verified connection role `{}` does not match store context role `{}`",
                conn.role().as_str(),
                ctx.role().as_str()
            ),
        });
    }
    Ok(())
}

fn decode_sha512_hex(raw: &str) -> Result<Sha512Digest, PgStoreError> {
    Sha512Digest::from_hex(raw).map_err(|_| {
        PgStoreError::WireProtocol("invalid SHA-512 hex digest column value".to_owned())
    })
}

fn parse_pg_bool(raw: &str) -> Result<bool, PgStoreError> {
    match raw {
        "t" | "true" | "TRUE" | "1" => Ok(true),
        "f" | "false" | "FALSE" | "0" => Ok(false),
        _ => Err(PgStoreError::WireProtocol(
            "invalid boolean column value".to_owned(),
        )),
    }
}

fn lock_conn<C>(mutex: &Mutex<C>) -> Result<std::sync::MutexGuard<'_, C>, PgStoreError> {
    mutex.lock().map_err(|_| PgStoreError::ConnectionPoisoned)
}

fn run_in_tx<C, T, F>(
    conn_mutex: &Mutex<VerifiedCatalogConnection<C>>,
    ctx: &PgStoreContext,
    isolation: TxIsolation,
    audit_sink: &GuardAuditSink,
    f: F,
) -> Result<T, PgStoreError>
where
    C: PgConnection,
    F: FnOnce(&mut TenantTx<'_, C>) -> Result<T, PgStoreError>,
{
    let mut guard = lock_conn(conn_mutex)?;
    let mut tx = ctx.begin_tx(&mut *guard, isolation, audit_sink)?;
    match f(&mut tx) {
        Ok(value) => {
            let _ = tx.commit()?;
            Ok(value)
        }
        Err(err) => {
            tx.rollback_if_open();
            Err(err)
        }
    }
}

fn retry_serializable<T, F>(mut op: F) -> Result<T, PgStoreError>
where
    F: FnMut() -> Result<T, PgStoreError>,
{
    for _ in 0..MAX_SERIALIZATION_RETRIES {
        match op() {
            Err(PgStoreError::SerializationConflict) => continue,
            other => return other,
        }
    }
    op()
}

/// Persisted per-tenant restore-admission execution fence stored in
/// `munio.trust_floor_restore_fences`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestoreFenceState {
    /// `true` when ordinary trust-floor advances are blocked pending anchored replay.
    pub fenced: bool,
    /// Minimum anchored epoch required to lift the execution fence.
    pub required_epoch: u64,
    /// Machine-readable reason recorded when the fence state was last updated.
    pub reason: String,
    /// Local floor epoch observed when the fence state was last updated.
    pub updated_at_epoch: u64,
}

/// PostgreSQL monotonic trust-floor store enforcing anchor-first two-phase commits, bounded
/// `SERIALIZABLE` retry, idempotent anchored reconciliation, and persistent restore-admission
/// execution fencing.
pub struct PgMonotonicFloorStore<C: PgConnection> {
    conn: Mutex<VerifiedCatalogConnection<C>>,
    ctx: PgStoreContext,
    audit_sink: GuardAuditSink,
}

impl<C: PgConnection> PgMonotonicFloorStore<C> {
    /// Construct a new [`PgMonotonicFloorStore`] bound to a catalog-verified `conn` and `ctx`.
    ///
    /// # Errors
    ///
    /// Returns [`PgStoreError::RolePostureViolation`] if `conn.role() != ctx.role()`.
    pub fn try_new(
        conn: VerifiedCatalogConnection<C>,
        ctx: PgStoreContext,
    ) -> Result<Self, PgStoreError> {
        verify_conn_role(&conn, &ctx)?;
        Ok(Self {
            conn: Mutex::new(conn),
            ctx,
            audit_sink: GuardAuditSink::new(),
        })
    }

    /// Borrow the durable [`GuardAuditSink`] recording every statement executed by this store.
    #[must_use]
    pub const fn audit_sink(&self) -> &GuardAuditSink {
        &self.audit_sink
    }

    /// Drain all recorded per-statement guard journal entries emitted by this store.
    ///
    /// # Errors
    ///
    /// Returns [`PgStoreError::ConnectionPoisoned`] if the internal lock is poisoned.
    pub fn drain_journal(&self) -> Result<Vec<GuardJournalEntry>, PgStoreError> {
        self.audit_sink.drain()
    }

    /// Read the persisted restore-admission fence state from `munio.trust_floor_restore_fences`.
    ///
    /// # Errors
    ///
    /// Returns a storage or wire error if the query fails.
    pub fn restore_fence_state(&self) -> Result<Option<RestoreFenceState>, PgStoreError> {
        run_in_tx(
            &self.conn,
            &self.ctx,
            TxIsolation::ReadCommitted,
            &self.audit_sink,
            |tx| read_restore_fence_in_tx(tx, self.ctx.tenant_id()),
        )
    }

    /// Returns `true` when the persisted fence row in `munio.trust_floor_restore_fences` marks
    /// this tenant as execution-fenced pending anchored restore replay.
    ///
    /// # Errors
    ///
    /// Returns a storage or wire error if reading the persisted fence state fails.
    pub fn is_execution_fenced(&self) -> Result<bool, PgStoreError> {
        Ok(self.restore_fence_state()?.is_some_and(|s| s.fenced))
    }

    /// Validate `next` against the persisted execution fence and current persisted floor, and
    /// construct a [`PendingAdvance`] ready for independent freshness-anchor acknowledgement.
    ///
    /// # Errors
    ///
    /// Returns [`PgStoreError::ExecutionFenced`] if fenced, [`PgStoreError::TrustFloorRejected`]
    /// if `next` violates tenant binding or strict monotonic successor rules, or a storage error.
    pub fn prepare_advance(
        &self,
        next: &FloorCheckpoint,
        trust_root_id: u64,
        role_id: u64,
    ) -> Result<PendingAdvance, PgStoreError> {
        if &next.tenant_id != self.ctx.tenant_id() {
            return Err(PgStoreError::TrustFloorRejected(
                "candidate checkpoint tenant_id does not match bound context".to_owned(),
            ));
        }
        let current = run_in_tx(
            &self.conn,
            &self.ctx,
            TxIsolation::ReadCommitted,
            &self.audit_sink,
            |tx| {
                if let Some(fence) = read_restore_fence_in_tx(tx, self.ctx.tenant_id())?
                    && fence.fenced
                {
                    return Err(PgStoreError::ExecutionFenced(format!(
                        "store is fenced pending anchored restore replay to epoch >= {} ({})",
                        fence.required_epoch, fence.reason
                    )));
                }
                read_latest_floor_in_tx(tx, &next.tenant_id)
            },
        )?;

        evaluate_trust_floor(current.as_ref(), None, next)
            .map_err(|err| PgStoreError::TrustFloorRejected(err.to_string()))?;
        Ok(PendingAdvance {
            tenant_id: next.tenant_id.clone(),
            trust_root_id,
            role_id,
            sequence: next.epoch,
            checkpoint_digest: next.state_digest,
        })
    }

    /// Commit a prepared [`PendingAdvance`] locally inside a `SERIALIZABLE` [`TenantTx`] (with
    /// bounded `40001` retry and idempotent anchored reconciliation) if and only if
    /// [`commit_advance`] returns [`AdvanceOutcome::Committed`].
    ///
    /// When `ack` is absent, uncertain, mismatched, or conflicting, PostgreSQL is NOT mutated and
    /// the exact [`AdvanceOutcome`] is returned so callers never report false success.
    ///
    /// # Errors
    ///
    /// Returns [`PgStoreError::ExecutionFenced`], [`PgStoreError::TrustFloorRejected`],
    /// [`PgStoreError::SerializationConflict`], or a storage error.
    pub fn commit_anchored_advance(
        &mut self,
        pending: &PendingAdvance,
        ack: &AnchorAckState,
    ) -> Result<AdvanceOutcome, PgStoreError> {
        if &pending.tenant_id != self.ctx.tenant_id() {
            return Err(PgStoreError::TrustFloorRejected(
                "pending advance tenant_id does not match bound context".to_owned(),
            ));
        }
        if self.is_execution_fenced()? {
            return Err(PgStoreError::ExecutionFenced(
                "store is fenced pending anchored restore replay".to_owned(),
            ));
        }
        let outcome = commit_advance(pending, ack);
        if outcome != AdvanceOutcome::Committed {
            return Ok(outcome);
        }
        let checkpoint = FloorCheckpoint {
            tenant_id: pending.tenant_id.clone(),
            epoch: pending.sequence,
            state_digest: pending.checkpoint_digest,
        };
        retry_serializable(|| self.persist_checkpoint_serializable(&checkpoint))?;
        Ok(AdvanceOutcome::Committed)
    }

    /// Evaluate restore admission against the independent freshness anchor and persist the
    /// resulting fence state durably in `munio.trust_floor_restore_fences`.
    ///
    /// Any decision other than [`RestoreDecision::Admit`] persists `fenced = true` so writes
    /// remain blocked even across process restarts until [`Self::complete_anchored_replay`]
    /// atomically replays the anchored checkpoint and lifts the fence.
    ///
    /// # Errors
    ///
    /// Returns a storage error if reading the local floor or persisting the fence fails.
    pub fn admit_restore(
        &mut self,
        backup_tenant: &TenantId,
        backup_epoch: u64,
        backup_digest: &Sha512Digest,
        anchor_read: &RestoreAnchorRead,
    ) -> Result<RestoreDecision, PgStoreError> {
        retry_serializable(|| {
            run_in_tx(
                &self.conn,
                &self.ctx,
                TxIsolation::Serializable,
                &self.audit_sink,
                |tx| {
                    let local_cp = read_latest_floor_in_tx(tx, self.ctx.tenant_id())?;
                    let local_epoch = local_cp.as_ref().map_or(0, |cp| cp.epoch);
                    let mut decision = restore_admission(
                        self.ctx.tenant_id(),
                        backup_tenant,
                        backup_epoch,
                        backup_digest,
                        local_epoch,
                        anchor_read,
                    );
                    // Cross-check the live local database floor against the claimed backup
                    // metadata so a mismatched or un-restored local DB can never be admitted
                    // without anchored replay.
                    if decision == RestoreDecision::Admit {
                        match local_cp.as_ref() {
                            None if backup_epoch > 0 => {
                                decision = RestoreDecision::ReplayRequired;
                            }
                            Some(cp) if cp.epoch < backup_epoch => {
                                decision = RestoreDecision::ReplayRequired;
                            }
                            Some(cp)
                                if cp.epoch == backup_epoch
                                    && &cp.state_digest != backup_digest =>
                            {
                                decision = RestoreDecision::DigestMismatch;
                            }
                            _ => {}
                        }
                    }
                    let fenced = decision != RestoreDecision::Admit;
                    let required_epoch = if fenced {
                        match anchor_read {
                            RestoreAnchorRead::AssertedFreshVerified { anchor_epoch, .. } => {
                                (*anchor_epoch).max(local_epoch).max(backup_epoch)
                            }
                            _ => local_epoch.max(backup_epoch),
                        }
                    } else {
                        backup_epoch
                    };
                    let reason = restore_fence_reason(decision);
                    upsert_restore_fence_in_tx(
                        tx,
                        self.ctx.tenant_id(),
                        fenced,
                        required_epoch,
                        reason,
                        local_epoch,
                    )?;
                    Ok(decision)
                },
            )
        })
    }

    /// Complete an anchored restore replay after a [`RestoreDecision::ReplayRequired`] fence,
    /// atomically persisting the verified anchor checkpoint and lifting the persisted fence inside
    /// a single `SERIALIZABLE` [`TenantTx`].
    ///
    /// # Errors
    ///
    /// Returns [`PgStoreError::TrustFloorRejected`] if `ack` does not commit `pending` or the
    /// replay epoch falls below the fenced `required_epoch`, or a storage error.
    pub fn complete_anchored_replay(
        &mut self,
        pending: &PendingAdvance,
        ack: &AnchorAckState,
    ) -> Result<(), PgStoreError> {
        if &pending.tenant_id != self.ctx.tenant_id() {
            return Err(PgStoreError::TrustFloorRejected(
                "replay tenant_id does not match bound context".to_owned(),
            ));
        }
        let outcome = commit_advance(pending, ack);
        if outcome != AdvanceOutcome::Committed {
            return Err(PgStoreError::TrustFloorRejected(format!(
                "anchored replay refused: outcome={outcome:?}"
            )));
        }
        let anchor_cp = FloorCheckpoint {
            tenant_id: pending.tenant_id.clone(),
            epoch: pending.sequence,
            state_digest: pending.checkpoint_digest,
        };
        retry_serializable(|| {
            run_in_tx(
                &self.conn,
                &self.ctx,
                TxIsolation::Serializable,
                &self.audit_sink,
                |tx| {
                    if let Some(fence) = read_restore_fence_in_tx(tx, self.ctx.tenant_id())?
                        && fence.fenced
                        && anchor_cp.epoch < fence.required_epoch
                    {
                        return Err(PgStoreError::TrustFloorRejected(format!(
                            "anchored replay epoch {} is below required fenced epoch {}",
                            anchor_cp.epoch, fence.required_epoch
                        )));
                    }
                    let current = read_latest_floor_in_tx(tx, &anchor_cp.tenant_id)?;
                    if current.as_ref() != Some(&anchor_cp) {
                        evaluate_trust_floor(current.as_ref(), Some(&anchor_cp), &anchor_cp)
                            .map_err(|err| PgStoreError::TrustFloorRejected(err.to_string()))?;
                        let epoch_str = anchor_cp.epoch.to_string();
                        let digest_hex = anchor_cp.state_digest.to_hex();
                        let res = tx
                            .execute_internal(
                                InternalQueryTemplate::InsertTrustFloor,
                                &[
                                    Some(anchor_cp.tenant_id.as_str()),
                                    Some(epoch_str.as_str()),
                                    Some(digest_hex.as_str()),
                                ],
                            )
                            .map_err(map_floor_write_err)?;
                        if res.rows.is_empty() {
                            return Err(PgStoreError::TrustFloorRejected(
                                "concurrent trust-floor checkpoint already at or above candidate epoch"
                                    .to_owned(),
                            ));
                        }
                    }
                    upsert_restore_fence_in_tx(
                        tx,
                        self.ctx.tenant_id(),
                        false,
                        anchor_cp.epoch,
                        "replayed",
                        anchor_cp.epoch,
                    )?;
                    Ok(())
                },
            )
        })
    }

    fn persist_checkpoint_serializable(
        &self,
        checkpoint: &FloorCheckpoint,
    ) -> Result<(), PgStoreError> {
        run_in_tx(
            &self.conn,
            &self.ctx,
            TxIsolation::Serializable,
            &self.audit_sink,
            |tx| {
                if let Some(fence) = read_restore_fence_in_tx(tx, self.ctx.tenant_id())?
                    && fence.fenced
                {
                    return Err(PgStoreError::ExecutionFenced(format!(
                        "store is fenced pending anchored restore replay to epoch >= {} ({})",
                        fence.required_epoch, fence.reason
                    )));
                }
                let current = read_latest_floor_in_tx(tx, &checkpoint.tenant_id)?;
                // Idempotent anchored reconciliation: if a prior crash committed this exact
                // anchor-verified checkpoint before reporting success, accept cleanly without
                // inserting a duplicate.
                if current.as_ref() == Some(checkpoint) {
                    return Ok(());
                }
                if let Some(existing) = &current
                    && existing.epoch == checkpoint.epoch
                {
                    return Err(PgStoreError::ConflictingDuplicate {
                        kind: "trust_floor_version",
                        key: checkpoint.epoch.to_string(),
                    });
                }
                evaluate_trust_floor(current.as_ref(), Some(checkpoint), checkpoint)
                    .map_err(|err| PgStoreError::TrustFloorRejected(err.to_string()))?;
                let epoch_str = checkpoint.epoch.to_string();
                let digest_hex = checkpoint.state_digest.to_hex();
                let res = tx
                    .execute_internal(
                        InternalQueryTemplate::InsertTrustFloor,
                        &[
                            Some(checkpoint.tenant_id.as_str()),
                            Some(epoch_str.as_str()),
                            Some(digest_hex.as_str()),
                        ],
                    )
                    .map_err(map_floor_write_err)?;
                if res.rows.is_empty() {
                    return Err(PgStoreError::TrustFloorRejected(
                        "concurrent trust-floor checkpoint already at or above candidate epoch"
                            .to_owned(),
                    ));
                }
                Ok(())
            },
        )
    }
}

const fn restore_fence_reason(decision: RestoreDecision) -> &'static str {
    match decision {
        RestoreDecision::Admit => "admitted",
        RestoreDecision::DigestMismatch => "restore_digest_mismatch",
        RestoreDecision::ReplayRequired => "restore_replay_required",
        RestoreDecision::AheadOfAnchor => "restore_ahead_of_anchor",
        RestoreDecision::Refused => "restore_refused",
    }
}

fn map_floor_write_err(err: PgStoreError) -> PgStoreError {
    match err {
        PgStoreError::ServerError { ref sqlstate, .. } if sqlstate == SQLSTATE_UNIQUE_VIOLATION => {
            PgStoreError::TrustFloorRejected(
                "concurrent trust-floor checkpoint already exists for epoch".to_owned(),
            )
        }
        other => other,
    }
}

fn read_latest_floor_in_tx<C: PgConnection>(
    tx: &mut TenantTx<'_, C>,
    tenant_id: &TenantId,
) -> Result<Option<FloorCheckpoint>, PgStoreError> {
    let res = tx.execute(
        QueryTemplate::SelectLatestTrustFloor,
        &[Some(tenant_id.as_str())],
    )?;
    let Some(row) = res.rows.first() else {
        return Ok(None);
    };
    let epoch = row.get_u64(0)?;
    let state_digest = decode_sha512_hex(row.get_str(1)?)?;
    Ok(Some(FloorCheckpoint {
        tenant_id: tenant_id.clone(),
        epoch,
        state_digest,
    }))
}

fn read_restore_fence_in_tx<C: PgConnection>(
    tx: &mut TenantTx<'_, C>,
    tenant_id: &TenantId,
) -> Result<Option<RestoreFenceState>, PgStoreError> {
    let res = tx.execute(
        QueryTemplate::SelectRestoreFence,
        &[Some(tenant_id.as_str())],
    )?;
    let Some(row) = res.rows.first() else {
        return Ok(None);
    };
    let fenced = parse_pg_bool(row.get_str(0)?)?;
    let required_epoch = row.get_u64(1)?;
    let reason = row.get_str(2)?.to_owned();
    let updated_at_epoch = row.get_u64(3)?;
    Ok(Some(RestoreFenceState {
        fenced,
        required_epoch,
        reason,
        updated_at_epoch,
    }))
}

fn upsert_restore_fence_in_tx<C: PgConnection>(
    tx: &mut TenantTx<'_, C>,
    tenant_id: &TenantId,
    fenced: bool,
    required_epoch: u64,
    reason: &str,
    updated_at_epoch: u64,
) -> Result<(), PgStoreError> {
    let fenced_str = if fenced { "true" } else { "false" };
    let req_str = required_epoch.to_string();
    let upd_str = updated_at_epoch.to_string();
    let _ = tx.execute_internal(
        InternalQueryTemplate::UpsertRestoreFence,
        &[
            Some(tenant_id.as_str()),
            Some(fenced_str),
            Some(req_str.as_str()),
            Some(reason),
            Some(upd_str.as_str()),
        ],
    )?;
    Ok(())
}

impl<C: PgConnection> FloorReader for PgMonotonicFloorStore<C> {
    type Error = PgStoreError;

    fn current_floor(&self, tenant_id: &TenantId) -> Result<Option<FloorCheckpoint>, Self::Error> {
        if tenant_id != self.ctx.tenant_id() {
            return Err(PgStoreError::TrustFloorRejected(
                "requested tenant_id does not match bound context".to_owned(),
            ));
        }
        run_in_tx(
            &self.conn,
            &self.ctx,
            TxIsolation::ReadCommitted,
            &self.audit_sink,
            |tx| read_latest_floor_in_tx(tx, tenant_id),
        )
    }
}

fn list_receipts_page_in_tx<C: PgConnection>(
    tx: &mut TenantTx<'_, C>,
    tenant_id: &TenantId,
    after_seq: u64,
    limit: u32,
) -> Result<(Vec<ReceiptRecord>, Option<u64>), PgStoreError> {
    let after_str = after_seq.to_string();
    let limit_str = limit.to_string();
    let res = tx.execute(
        QueryTemplate::ListReceipts,
        &[
            Some(tenant_id.as_str()),
            Some(after_str.as_str()),
            Some(limit_str.as_str()),
        ],
    )?;
    let mut out = Vec::with_capacity(res.rows.len());
    let mut last_seq: Option<u64> = None;
    for row in &res.rows {
        let seq = row.get_u64(0)?;
        let receipt_id = ReceiptId::parse(row.get_str(1)?).map_err(|_| {
            PgStoreError::WireProtocol("invalid persisted receipt_id column value".to_owned())
        })?;
        let floor_epoch = row.get_u64(2)?;
        let payload_digest = decode_sha512_hex(row.get_str(3)?)?;
        last_seq = Some(seq);
        out.push(ReceiptRecord::new(
            receipt_id,
            tenant_id.clone(),
            floor_epoch,
            payload_digest,
        ));
    }
    let next_cursor = if out.len() == usize::try_from(limit).unwrap_or(usize::MAX) {
        last_seq
    } else {
        None
    };
    Ok((out, next_cursor))
}

/// PostgreSQL tenant-scoped durable idempotent receipt store built on [`TenantTx`].
pub struct PgDurableReceiptStore<C: PgConnection> {
    conn: Mutex<VerifiedCatalogConnection<C>>,
    ctx: PgStoreContext,
    audit_sink: GuardAuditSink,
}

impl<C: PgConnection> PgDurableReceiptStore<C> {
    /// Construct a new [`PgDurableReceiptStore`] bound to a catalog-verified `conn` and `ctx`.
    ///
    /// # Errors
    ///
    /// Returns [`PgStoreError::RolePostureViolation`] if `conn.role() != ctx.role()`.
    pub fn try_new(
        conn: VerifiedCatalogConnection<C>,
        ctx: PgStoreContext,
    ) -> Result<Self, PgStoreError> {
        verify_conn_role(&conn, &ctx)?;
        Ok(Self {
            conn: Mutex::new(conn),
            ctx,
            audit_sink: GuardAuditSink::new(),
        })
    }

    /// Borrow the durable [`GuardAuditSink`] recording every statement executed by this store.
    #[must_use]
    pub const fn audit_sink(&self) -> &GuardAuditSink {
        &self.audit_sink
    }

    /// Drain all recorded per-statement guard journal entries.
    ///
    /// # Errors
    ///
    /// Returns [`PgStoreError::ConnectionPoisoned`] if the internal lock is poisoned.
    pub fn drain_journal(&self) -> Result<Vec<GuardJournalEntry>, PgStoreError> {
        self.audit_sink.drain()
    }

    /// Fetch a single keyset-paginated slice of durable receipts with `seq > after_seq`, up to
    /// `limit` (`1..=MAX_RECEIPT_PAGE_SIZE`). Returns `(records, next_after_seq)`.
    ///
    /// # Errors
    ///
    /// Returns [`PgStoreError::InvalidInput`] on tenant mismatch or out-of-range `limit`, or a
    /// storage/wire error.
    pub fn list_receipts_page(
        &self,
        tenant_id: &TenantId,
        after_seq: u64,
        limit: u32,
    ) -> Result<(Vec<ReceiptRecord>, Option<u64>), PgStoreError> {
        if tenant_id != self.ctx.tenant_id() {
            return Err(PgStoreError::InvalidInput(
                "receipt list tenant_id does not match bound context".to_owned(),
            ));
        }
        if limit == 0 || limit > MAX_RECEIPT_PAGE_SIZE {
            return Err(PgStoreError::InvalidInput(format!(
                "receipt page limit must be in 1..={MAX_RECEIPT_PAGE_SIZE}"
            )));
        }
        run_in_tx(
            &self.conn,
            &self.ctx,
            TxIsolation::ReadCommitted,
            &self.audit_sink,
            |tx| list_receipts_page_in_tx(tx, tenant_id, after_seq, limit),
        )
    }
}

impl<C: PgConnection> DurableReceiptStore for PgDurableReceiptStore<C> {
    type Error = PgStoreError;

    fn append_idempotent(&mut self, receipt: ReceiptRecord) -> Result<bool, Self::Error> {
        if &receipt.tenant_id != self.ctx.tenant_id() {
            return Err(PgStoreError::InvalidInput(
                "receipt tenant_id does not match bound context".to_owned(),
            ));
        }
        retry_serializable(|| {
            run_in_tx(
                &self.conn,
                &self.ctx,
                TxIsolation::Serializable,
                &self.audit_sink,
                |tx| {
                    let existing = tx.execute(
                        QueryTemplate::SelectReceiptById,
                        &[
                            Some(receipt.tenant_id.as_str()),
                            Some(receipt.receipt_id.as_str()),
                        ],
                    )?;
                    if let Some(row) = existing.rows.first() {
                        let stored_epoch = row.get_u64(1)?;
                        let stored_digest = decode_sha512_hex(row.get_str(2)?)?;
                        if stored_epoch == receipt.floor_epoch
                            && stored_digest == receipt.payload_digest
                        {
                            return Ok(false);
                        }
                        return Err(PgStoreError::ConflictingDuplicate {
                            kind: "receipt",
                            key: receipt.receipt_id.as_str().to_owned(),
                        });
                    }

                    let epoch_str = receipt.floor_epoch.to_string();
                    let digest_hex = receipt.payload_digest.to_hex();
                    let res = tx.execute(
                        QueryTemplate::InsertReceipt,
                        &[
                            Some(receipt.tenant_id.as_str()),
                            Some(receipt.receipt_id.as_str()),
                            Some(epoch_str.as_str()),
                            Some(digest_hex.as_str()),
                        ],
                    )?;
                    if res.rows.len() != 1 || res.rows[0].get_u64(0)? == 0 {
                        return Err(PgStoreError::WireProtocol(
                            "InsertReceipt did not return a positive allocated receipt sequence"
                                .to_owned(),
                        ));
                    }
                    Ok(true)
                },
            )
        })
    }

    fn contains(&self, tenant_id: &TenantId, receipt_id: &ReceiptId) -> Result<bool, Self::Error> {
        if tenant_id != self.ctx.tenant_id() {
            return Err(PgStoreError::InvalidInput(
                "receipt lookup tenant_id does not match bound context".to_owned(),
            ));
        }
        run_in_tx(
            &self.conn,
            &self.ctx,
            TxIsolation::ReadCommitted,
            &self.audit_sink,
            |tx| {
                let res = tx.execute(
                    QueryTemplate::SelectReceiptById,
                    &[Some(tenant_id.as_str()), Some(receipt_id.as_str())],
                )?;
                Ok(!res.rows.is_empty())
            },
        )
    }

    fn list_receipts(&self, tenant_id: &TenantId) -> Result<Vec<ReceiptRecord>, Self::Error> {
        if tenant_id != self.ctx.tenant_id() {
            return Err(PgStoreError::InvalidInput(
                "receipt list tenant_id does not match bound context".to_owned(),
            ));
        }
        run_in_tx(
            &self.conn,
            &self.ctx,
            TxIsolation::RepeatableRead,
            &self.audit_sink,
            |tx| {
                let mut all = Vec::new();
                let mut cursor = 0_u64;
                for _ in 0..MAX_RECEIPT_SCAN_PAGES {
                    let (page, next) =
                        list_receipts_page_in_tx(tx, tenant_id, cursor, DEFAULT_RECEIPT_PAGE_SIZE)?;
                    all.extend(page);
                    match next {
                        Some(next_seq) if next_seq > cursor => cursor = next_seq,
                        None => return Ok(all),
                        Some(_) => {
                            return Err(PgStoreError::WireProtocol(
                                "non-monotonic receipt keyset pagination cursor".to_owned(),
                            ));
                        }
                    }
                }
                Err(PgStoreError::WireProtocol(format!(
                    "receipt pagination exceeded maximum page bound ({MAX_RECEIPT_SCAN_PAGES})"
                )))
            },
        )
    }
}

/// Closed delivery lifecycle state of a transactional outbox event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutboxEventStatus {
    /// Queued for worker claim (`status = 'pending'`).
    Pending,
    /// Leased to a worker (`status = 'claimed'`).
    Claimed,
    /// Acknowledged delivered (`status = 'delivered'`).
    Delivered,
}

impl OutboxEventStatus {
    /// Canonical PostgreSQL text literal stored in `munio.outbox_events.status`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Claimed => "claimed",
            Self::Delivered => "delivered",
        }
    }

    /// Parse a canonical PostgreSQL `munio.outbox_events.status` column value.
    ///
    /// # Errors
    ///
    /// Returns [`PgStoreError::WireProtocol`] if the persisted status is unrecognized.
    pub fn parse(raw: &str) -> Result<Self, PgStoreError> {
        match raw {
            "pending" => Ok(Self::Pending),
            "claimed" => Ok(Self::Claimed),
            "delivered" => Ok(Self::Delivered),
            _ => Err(PgStoreError::WireProtocol(
                "invalid outbox_events.status column value".to_owned(),
            )),
        }
    }
}

/// Input payload for enqueueing a new transactional outbox event (always persisted with
/// `status = 'pending'`, `claimed_by = NULL`, and `lease_expires_at_unix_secs = NULL`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewOutboxEvent {
    /// Owning tenant identifier.
    pub tenant_id: TenantId,
    /// Stable event identifier within the tenant.
    pub event_id: String,
    /// Domain event kind name.
    pub event_kind: String,
    /// Canonical payload digest hex string.
    pub payload_digest: String,
    /// Retention expiry Unix timestamp in seconds.
    pub expires_at_unix_secs: i64,
}

/// Transactional outbox event persisted in `munio.outbox_events`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboxEventRecord {
    /// Owning tenant identifier.
    pub tenant_id: TenantId,
    /// Stable event identifier within the tenant.
    pub event_id: String,
    /// Domain event kind name.
    pub event_kind: String,
    /// Canonical payload digest hex string.
    pub payload_digest: String,
    /// Delivery status ([`OutboxEventStatus`]).
    pub status: OutboxEventStatus,
    /// Retention expiry Unix timestamp in seconds.
    pub expires_at_unix_secs: i64,
    /// Worker identifier holding the active lease, if claimed.
    pub claimed_by: Option<String>,
    /// Lease expiry Unix timestamp in seconds, if claimed.
    pub lease_expires_at_unix_secs: Option<i64>,
}

/// PostgreSQL transactional outbox store enforcing role boundaries (`munio_app` enqueues,
/// `munio_worker_outbox` atomically leases and marks delivered, `munio_worker_retention` purges
/// expired entries).
pub struct PgOutboxStore<C: PgConnection> {
    conn: Mutex<VerifiedCatalogConnection<C>>,
    ctx: PgStoreContext,
    audit_sink: GuardAuditSink,
}

impl<C: PgConnection> PgOutboxStore<C> {
    /// Construct a new [`PgOutboxStore`] bound to a catalog-verified `conn` and `ctx`.
    ///
    /// # Errors
    ///
    /// Returns [`PgStoreError::RolePostureViolation`] if `conn.role() != ctx.role()`.
    pub fn try_new(
        conn: VerifiedCatalogConnection<C>,
        ctx: PgStoreContext,
    ) -> Result<Self, PgStoreError> {
        verify_conn_role(&conn, &ctx)?;
        Ok(Self {
            conn: Mutex::new(conn),
            ctx,
            audit_sink: GuardAuditSink::new(),
        })
    }

    /// Borrow the durable [`GuardAuditSink`] recording every statement executed by this store.
    #[must_use]
    pub const fn audit_sink(&self) -> &GuardAuditSink {
        &self.audit_sink
    }

    /// Drain all recorded per-statement guard journal entries.
    ///
    /// # Errors
    ///
    /// Returns [`PgStoreError::ConnectionPoisoned`] if the internal lock is poisoned.
    pub fn drain_journal(&self) -> Result<Vec<GuardJournalEntry>, PgStoreError> {
        self.audit_sink.drain()
    }

    /// Enqueue a new outbox event inside a [`TenantTx`]. The database insert always sets
    /// `status = 'pending'`, `claimed_by = NULL`, and `lease_expires_at_unix_secs = NULL`.
    ///
    /// # Errors
    ///
    /// Returns [`PgStoreError::InvalidInput`], [`PgStoreError::RoleOperationDenied`], or a storage
    /// error.
    pub fn enqueue(&mut self, event: &NewOutboxEvent) -> Result<(), PgStoreError> {
        if &event.tenant_id != self.ctx.tenant_id()
            || event.event_id.is_empty()
            || event.event_kind.is_empty()
            || event.payload_digest.is_empty()
        {
            return Err(PgStoreError::InvalidInput(
                "invalid outbox event tenant_id or empty event_id/event_kind/payload_digest"
                    .to_owned(),
            ));
        }
        run_in_tx(
            &self.conn,
            &self.ctx,
            TxIsolation::ReadCommitted,
            &self.audit_sink,
            |tx| {
                let exp = event.expires_at_unix_secs.to_string();
                let _ = tx.execute(
                    QueryTemplate::InsertOutboxEvent,
                    &[
                        Some(event.tenant_id.as_str()),
                        Some(event.event_id.as_str()),
                        Some(event.event_kind.as_str()),
                        Some(event.payload_digest.as_str()),
                        Some(exp.as_str()),
                    ],
                )?;
                Ok(())
            },
        )
    }

    /// Atomically claim and lease up to `limit` pending (or lease-expired) outbox events for
    /// `worker_id` using `FOR UPDATE OF o SKIP LOCKED`.
    ///
    /// Events are selected in deterministic bytewise lexical `event_id COLLATE "C" ASC` order and
    /// re-sorted by `event_id` bytes before returning (since PostgreSQL `UPDATE ... FROM ...
    /// RETURNING` does not guarantee output row ordering). Callers requiring chronological claim
    /// order should encode lexicographically ordered identifiers (such as UUIDv7 or ULID).
    ///
    /// # Errors
    ///
    /// Returns [`PgStoreError::InvalidInput`], [`PgStoreError::RoleOperationDenied`], or a storage
    /// error.
    pub fn claim_pending(
        &mut self,
        worker_id: &str,
        now_unix_secs: i64,
        lease_duration_secs: i64,
        limit: u32,
    ) -> Result<Vec<OutboxEventRecord>, PgStoreError> {
        if worker_id.is_empty() || lease_duration_secs <= 0 || limit == 0 {
            return Err(PgStoreError::InvalidInput(
                "claim_pending requires non-empty worker_id, positive lease_duration_secs, and limit >= 1"
                    .to_owned(),
            ));
        }
        let lease_until = now_unix_secs
            .checked_add(lease_duration_secs)
            .ok_or_else(|| {
                PgStoreError::InvalidInput("lease expiry timestamp overflow".to_owned())
            })?;
        run_in_tx(
            &self.conn,
            &self.ctx,
            TxIsolation::ReadCommitted,
            &self.audit_sink,
            |tx| {
                let now_str = now_unix_secs.to_string();
                let lease_str = lease_until.to_string();
                let limit_str = limit.to_string();
                let res = tx.execute(
                    QueryTemplate::ClaimPendingOutboxEvents,
                    &[
                        Some(self.ctx.tenant_id().as_str()),
                        Some(worker_id),
                        Some(now_str.as_str()),
                        Some(lease_str.as_str()),
                        Some(limit_str.as_str()),
                    ],
                )?;
                let mut out = Vec::with_capacity(res.rows.len());
                for row in &res.rows {
                    let status = OutboxEventStatus::parse(row.get_str(3)?)?;
                    let expires_at_unix_secs = row.get_str(4)?.parse::<i64>().map_err(|_| {
                        PgStoreError::WireProtocol(
                            "invalid expires_at_unix_secs column value".to_owned(),
                        )
                    })?;
                    let claimed_by = row.get_opt_str(5)?.map(str::to_owned);
                    let lease_expires_at_unix_secs = match row.get_opt_str(6)? {
                        Some(raw) => Some(raw.parse::<i64>().map_err(|_| {
                            PgStoreError::WireProtocol(
                                "invalid lease_expires_at_unix_secs column value".to_owned(),
                            )
                        })?),
                        None => None,
                    };
                    out.push(OutboxEventRecord {
                        tenant_id: self.ctx.tenant_id().clone(),
                        event_id: row.get_str(0)?.to_owned(),
                        event_kind: row.get_str(1)?.to_owned(),
                        payload_digest: row.get_str(2)?.to_owned(),
                        status,
                        expires_at_unix_secs,
                        claimed_by,
                        lease_expires_at_unix_secs,
                    });
                }
                out.sort_by(|a, b| a.event_id.as_bytes().cmp(b.event_id.as_bytes()));
                Ok(out)
            },
        )
    }

    /// Mark an outbox event as delivered (`munio_worker_outbox` role) if and only if it is
    /// currently claimed by `worker_id`. Returns `Ok(true)` when transitioned, `Ok(false)` when
    /// not claimed by `worker_id` or already delivered.
    ///
    /// # Errors
    ///
    /// Returns [`PgStoreError::InvalidInput`], [`PgStoreError::RoleOperationDenied`], or a storage
    /// error.
    pub fn mark_delivered(
        &mut self,
        worker_id: &str,
        event_id: &str,
    ) -> Result<bool, PgStoreError> {
        if worker_id.is_empty() || event_id.is_empty() {
            return Err(PgStoreError::InvalidInput(
                "worker_id and event_id must be non-empty".to_owned(),
            ));
        }
        run_in_tx(
            &self.conn,
            &self.ctx,
            TxIsolation::ReadCommitted,
            &self.audit_sink,
            |tx| {
                let res = tx.execute(
                    QueryTemplate::MarkOutboxEventDelivered,
                    &[
                        Some(self.ctx.tenant_id().as_str()),
                        Some(event_id),
                        Some(worker_id),
                    ],
                )?;
                Ok(!res.rows.is_empty())
            },
        )
    }

    /// Purge outbox events whose retention TTL has elapsed (`expires_at_unix_secs <= now_unix_secs`)
    /// under the `munio_worker_retention` role.
    ///
    /// This is a best-effort TTL retention sweep and deletes expired rows regardless of delivery
    /// status (`pending`, `claimed`, or `delivered`).
    ///
    /// # Errors
    ///
    /// Returns [`PgStoreError::RoleOperationDenied`] or a storage error.
    pub fn purge_expired(&mut self, now_unix_secs: i64) -> Result<(), PgStoreError> {
        run_in_tx(
            &self.conn,
            &self.ctx,
            TxIsolation::ReadCommitted,
            &self.audit_sink,
            |tx| {
                let now_str = now_unix_secs.to_string();
                let _ = tx.execute(
                    QueryTemplate::PurgeExpiredOutboxEvents,
                    &[Some(self.ctx.tenant_id().as_str()), Some(now_str.as_str())],
                )?;
                Ok(())
            },
        )
    }
}

/// Durable idempotency outcome record persisted in `munio.idempotency_outcomes`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdempotencyOutcomeRecord {
    /// Owning tenant identifier.
    pub tenant_id: TenantId,
    /// Stable idempotency key within the tenant.
    pub idempotency_key: String,
    /// Canonical request digest hex string.
    pub request_digest: String,
    /// Canonical response digest hex string.
    pub response_digest: String,
    /// Retention expiry Unix timestamp in seconds.
    pub expires_at_unix_secs: i64,
}

/// PostgreSQL idempotency ledger store built on [`TenantTx`].
pub struct PgIdempotencyStore<C: PgConnection> {
    conn: Mutex<VerifiedCatalogConnection<C>>,
    ctx: PgStoreContext,
    audit_sink: GuardAuditSink,
}

impl<C: PgConnection> PgIdempotencyStore<C> {
    /// Construct a new [`PgIdempotencyStore`] bound to a catalog-verified `conn` and `ctx`.
    ///
    /// # Errors
    ///
    /// Returns [`PgStoreError::RolePostureViolation`] if `conn.role() != ctx.role()`.
    pub fn try_new(
        conn: VerifiedCatalogConnection<C>,
        ctx: PgStoreContext,
    ) -> Result<Self, PgStoreError> {
        verify_conn_role(&conn, &ctx)?;
        Ok(Self {
            conn: Mutex::new(conn),
            ctx,
            audit_sink: GuardAuditSink::new(),
        })
    }

    /// Borrow the durable [`GuardAuditSink`] recording every statement executed by this store.
    #[must_use]
    pub const fn audit_sink(&self) -> &GuardAuditSink {
        &self.audit_sink
    }

    /// Drain all recorded per-statement guard journal entries.
    ///
    /// # Errors
    ///
    /// Returns [`PgStoreError::ConnectionPoisoned`] if the internal lock is poisoned.
    pub fn drain_journal(&self) -> Result<Vec<GuardJournalEntry>, PgStoreError> {
        self.audit_sink.drain()
    }

    /// Record an idempotency outcome, returning `Ok(true)` if newly inserted, `Ok(false)` on exact
    /// replay, or `Err(PgStoreError::ConflictingDuplicate)` if the same key was already recorded
    /// with a differing `request_digest` or `response_digest`.
    ///
    /// # Errors
    ///
    /// Returns [`PgStoreError::InvalidInput`], [`PgStoreError::ConflictingDuplicate`],
    /// [`PgStoreError::RoleOperationDenied`], or a storage error.
    pub fn record_idempotent(
        &mut self,
        record: &IdempotencyOutcomeRecord,
    ) -> Result<bool, PgStoreError> {
        if &record.tenant_id != self.ctx.tenant_id() || record.idempotency_key.is_empty() {
            return Err(PgStoreError::InvalidInput(
                "invalid idempotency tenant_id or empty key".to_owned(),
            ));
        }
        retry_serializable(|| {
            run_in_tx(
                &self.conn,
                &self.ctx,
                TxIsolation::Serializable,
                &self.audit_sink,
                |tx| {
                    let existing = tx.execute(
                        QueryTemplate::SelectIdempotencyOutcome,
                        &[
                            Some(record.tenant_id.as_str()),
                            Some(record.idempotency_key.as_str()),
                        ],
                    )?;
                    if let Some(row) = existing.rows.first() {
                        let req_d = row.get_str(1)?;
                        let resp_d = row.get_str(2)?;
                        if req_d == record.request_digest && resp_d == record.response_digest {
                            return Ok(false);
                        }
                        return Err(PgStoreError::ConflictingDuplicate {
                            kind: "idempotency",
                            key: record.idempotency_key.clone(),
                        });
                    }

                    let exp = record.expires_at_unix_secs.to_string();
                    let _ = tx.execute(
                        QueryTemplate::InsertIdempotencyOutcome,
                        &[
                            Some(record.tenant_id.as_str()),
                            Some(record.idempotency_key.as_str()),
                            Some(record.request_digest.as_str()),
                            Some(record.response_digest.as_str()),
                            Some(exp.as_str()),
                        ],
                    )?;
                    Ok(true)
                },
            )
        })
    }

    /// Purge expired idempotency records (`munio_worker_retention`).
    ///
    /// # Errors
    ///
    /// Returns [`PgStoreError::RoleOperationDenied`] or a storage error.
    pub fn purge_expired(&mut self, now_unix_secs: i64) -> Result<(), PgStoreError> {
        run_in_tx(
            &self.conn,
            &self.ctx,
            TxIsolation::ReadCommitted,
            &self.audit_sink,
            |tx| {
                let now_str = now_unix_secs.to_string();
                let _ = tx.execute(
                    QueryTemplate::PurgeExpiredIdempotencyOutcomes,
                    &[Some(self.ctx.tenant_id().as_str()), Some(now_str.as_str())],
                )?;
                Ok(())
            },
        )
    }
}

#[cfg(test)]
mod tests {
    use munio_contracts::digest::Sha256Digest;
    use munio_contracts::ids::PrincipalId;
    use munio_contracts::tenancy::ContextGucStatement;
    use munio_tenancy::error::TenancyError;
    use munio_tenancy::identity::{
        AuthAssurance, IdentityVerifier, IssuerId, OrgScope, PrincipalBinding, PrincipalKind,
        RequestId, SubjectId, TenantResolutionRequest, VerifiedClaims, resolve_tenant_context,
        verify_identity,
    };
    use munio_tenancy::tenant::{
        CanonicalSlug, DataResidencyPolicy, RegionId, Tenant, TenantQuotas,
    };

    use super::*;
    use crate::roles::VerifiedRoleConnection;
    use crate::wire::{ConnectionHealth, PgRow, PgServerVersion, PgTransactionStatus, QueryResult};

    struct StubVerifier;
    impl IdentityVerifier for StubVerifier {
        type Credential = VerifiedClaims;

        fn verify_credential(
            &self,
            cred: &Self::Credential,
        ) -> Result<VerifiedClaims, TenancyError> {
            Ok(cred.clone())
        }
    }

    fn build_resolved(
        tenant_str: &str,
    ) -> Result<(ResolvedTenantContext, ActionScope), PgStoreError> {
        let tid = TenantId::parse(tenant_str)?;
        let region = RegionId::parse("eu-west-1")?;
        let residency = DataResidencyPolicy::new(region.clone(), vec![region], false)?;
        let mut tenant = Tenant::new_provisioning(
            tid.clone(),
            CanonicalSlug::parse(&format!("t-{}", &tenant_str[..8]))?,
            "Floor Unit Tenant",
            None,
            residency,
            TenantQuotas::new(10, 10, 4, 4)?,
        )?;
        tenant.activate()?;
        let principal_id = PrincipalId::parse("operator-floor-unit")
            .map_err(|e| PgStoreError::InvalidInput(e.to_string()))?;
        let issuer = IssuerId::parse("https://idp.munio.example")?;
        let subject = SubjectId::parse("operator-floor-unit")?;
        let claims = VerifiedClaims {
            principal_id: principal_id.clone(),
            kind: PrincipalKind::Human,
            issuer: issuer.clone(),
            subject: subject.clone(),
            assurance: AuthAssurance::PhishingResistantMfa,
        };
        let identity = verify_identity(&StubVerifier, &claims)?;
        let binding = PrincipalBinding::new(
            tid,
            principal_id,
            PrincipalKind::Human,
            issuer,
            subject,
            true,
            OrgScope::whole_tenant(),
        )?;
        let action = ActionScope::parse("fleet.write")?;
        let req = TenantResolutionRequest {
            identity,
            action: action.clone(),
            target_org_unit: None,
            request_id: RequestId::parse("req-floor-unit")?,
            policy_revision: Sha256Digest::from_bytes([0x11; 32]),
            recovery_generation: 0,
            now_unix_secs: 1_700_000_100,
            allow_ai_assistant: false,
        };
        let resolved = resolve_tenant_context(&req, &tenant, Some(&binding), None, None)?;
        Ok((resolved, action))
    }

    struct MiniPgConn {
        role: RuntimeRole,
        health: ConnectionHealth,
        in_tx: bool,
        bound_gucs: Vec<String>,
        begin_sqls: Vec<String>,
        template_results: Vec<Result<QueryResult, PgStoreError>>,
    }

    impl MiniPgConn {
        fn with_results(
            role: RuntimeRole,
            template_results: Vec<Result<QueryResult, PgStoreError>>,
        ) -> Result<VerifiedCatalogConnection<Self>, PgStoreError> {
            let role_verified = VerifiedRoleConnection::establish(
                Self {
                    role,
                    health: ConnectionHealth::Healthy,
                    in_tx: false,
                    bound_gucs: Vec::new(),
                    begin_sqls: Vec::new(),
                    template_results,
                },
                role,
            )?;
            VerifiedCatalogConnection::verify(role_verified)
        }
    }

    impl PgConnection for MiniPgConn {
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
            if sql == RuntimeRole::posture_check_sql() {
                let r = self.role.as_str().to_owned();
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
                    rows: vec![PgRow::new(vec![Some(self.role.as_str().to_owned())])],
                    command_tag: "SELECT 1".to_owned(),
                });
            }
            if sql == RuntimeRole::ownership_check_sql() {
                return Ok(QueryResult {
                    rows: vec![PgRow::new(vec![Some("0".to_owned())])],
                    command_tag: "SELECT 1".to_owned(),
                });
            }
            if let Some(res) = crate::schema::mock_canonical_catalog_query(sql) {
                return Ok(res);
            }
            if sql
                == "SELECT pg_catalog.pg_backend_pid()::bigint, l.virtualtransaction::text FROM pg_catalog.pg_locks l WHERE l.pid = pg_catalog.pg_backend_pid() AND l.locktype = 'virtualxid' LIMIT 1"
            {
                return Ok(QueryResult {
                    rows: vec![PgRow::new(vec![
                        Some("404".to_owned()),
                        Some("3/5001".to_owned()),
                    ])],
                    command_tag: "SELECT 1".to_owned(),
                });
            }
            if sql == crate::tenant_tx::TX_BACKEND_PID_SQL {
                return Ok(QueryResult {
                    rows: vec![PgRow::new(vec![Some("404".to_owned())])],
                    command_tag: "SELECT 1".to_owned(),
                });
            }
            if sql == crate::tenant_tx::pre_commit_guc_reread_sql() {
                let vals = if self.in_tx && !self.bound_gucs.is_empty() {
                    self.bound_gucs.iter().cloned().map(Some).collect()
                } else {
                    vec![Some(String::new()); ContextGucStatement::ALL.len()]
                };
                return Ok(QueryResult {
                    rows: vec![PgRow::new(vals)],
                    command_tag: "SELECT 1".to_owned(),
                });
            }
            if sql.starts_with("BEGIN") {
                self.in_tx = true;
                self.bound_gucs.clear();
                self.begin_sqls.push(sql.to_owned());
                return Ok(QueryResult {
                    rows: Vec::new(),
                    command_tag: "BEGIN".to_owned(),
                });
            }
            if sql == "COMMIT" || sql == "ROLLBACK" {
                self.in_tx = false;
                self.bound_gucs.clear();
                return Ok(QueryResult {
                    rows: Vec::new(),
                    command_tag: sql.to_owned(),
                });
            }
            Ok(QueryResult::default())
        }

        fn query_params(
            &mut self,
            sql: &str,
            params: &[Option<&str>],
        ) -> Result<QueryResult, PgStoreError> {
            if self.health == ConnectionHealth::Poisoned {
                return Err(PgStoreError::ConnectionPoisoned);
            }
            if sql.starts_with("SELECT set_config(") {
                self.bound_gucs
                    .push(params.first().copied().flatten().unwrap_or("").to_owned());
                return Ok(QueryResult::default());
            }
            if self.template_results.is_empty() {
                return Ok(QueryResult::default());
            }
            self.template_results.remove(0)
        }

        fn backend_pid(&self) -> u32 {
            404
        }

        fn server_version(&self) -> Option<PgServerVersion> {
            Some(PgServerVersion {
                major: 17,
                minor: 12,
                is_prerelease: false,
            })
        }
    }

    #[test]
    fn store_context_role_mismatch_and_error_guards_fail_closed() -> Result<(), PgStoreError> {
        let (resolved, action) = build_resolved("0193a8b2-7c4d-7e01-8a9b-0123456789aa")?;
        let other_tenant = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789bb")?;
        let good_salt = vec![0x33u8; 16];

        assert!(matches!(
            PgStoreContext::new(
                RuntimeRole::Resolver,
                resolved.clone(),
                action.clone(),
                None,
                good_salt.clone(),
            ),
            Err(PgStoreError::RoleOperationDenied { .. })
        ));
        assert!(matches!(
            PgStoreContext::new(
                RuntimeRole::App,
                resolved.clone(),
                action.clone(),
                None,
                vec![0u8; 16],
            ),
            Err(PgStoreError::InvalidGuardSalt)
        ));
        let ctx = PgStoreContext::new(
            RuntimeRole::App,
            resolved.clone(),
            action.clone(),
            None,
            good_salt.clone(),
        )?;
        assert_eq!(ctx.role(), RuntimeRole::App);
        assert_eq!(
            ctx.tenant_id().as_str(),
            "0193a8b2-7c4d-7e01-8a9b-0123456789aa"
        );
        let debug_repr = format!("{ctx:?}");
        assert!(debug_repr.contains("[REDACTED]"));
        assert!(!debug_repr.contains("51, 51, 51"));

        // Role mismatch between VerifiedRoleConnection and PgStoreContext fails closed on all stores.
        let wrong_role_conn = MiniPgConn::with_results(RuntimeRole::WorkerOutbox, vec![])?;
        assert!(matches!(
            PgMonotonicFloorStore::try_new(wrong_role_conn, ctx.clone()),
            Err(PgStoreError::RolePostureViolation { .. })
        ));
        let wrong_role_conn2 = MiniPgConn::with_results(RuntimeRole::WorkerOutbox, vec![])?;
        assert!(matches!(
            PgDurableReceiptStore::try_new(wrong_role_conn2, ctx.clone()),
            Err(PgStoreError::RolePostureViolation { .. })
        ));
        let wrong_role_conn3 = MiniPgConn::with_results(RuntimeRole::WorkerOutbox, vec![])?;
        assert!(matches!(
            PgOutboxStore::try_new(wrong_role_conn3, ctx.clone()),
            Err(PgStoreError::RolePostureViolation { .. })
        ));
        let wrong_role_conn4 = MiniPgConn::with_results(RuntimeRole::WorkerOutbox, vec![])?;
        assert!(matches!(
            PgIdempotencyStore::try_new(wrong_role_conn4, ctx.clone()),
            Err(PgStoreError::RolePostureViolation { .. })
        ));

        // parse_pg_bool, restore_fence_reason & map_floor_write_err coverage.
        assert_eq!(restore_fence_reason(RestoreDecision::Admit), "admitted");
        assert_eq!(
            restore_fence_reason(RestoreDecision::DigestMismatch),
            "restore_digest_mismatch"
        );
        assert_eq!(
            restore_fence_reason(RestoreDecision::ReplayRequired),
            "restore_replay_required"
        );
        assert_eq!(
            restore_fence_reason(RestoreDecision::AheadOfAnchor),
            "restore_ahead_of_anchor"
        );
        assert_eq!(
            restore_fence_reason(RestoreDecision::Refused),
            "restore_refused"
        );
        assert!(parse_pg_bool("t")?);
        assert!(!parse_pg_bool("f")?);
        let bool_err = parse_pg_bool("secret-bool-value");
        assert!(
            matches!(bool_err, Err(PgStoreError::WireProtocol(ref m)) if !m.contains("secret-bool-value"))
        );
        let hex_err = decode_sha512_hex("secret-digest-value");
        assert!(
            matches!(hex_err, Err(PgStoreError::WireProtocol(ref m)) if !m.contains("secret-digest-value"))
        );
        assert_eq!(OutboxEventStatus::Pending.as_str(), "pending");
        assert_eq!(OutboxEventStatus::Claimed.as_str(), "claimed");
        assert_eq!(OutboxEventStatus::Delivered.as_str(), "delivered");
        assert_eq!(
            OutboxEventStatus::parse("pending")?,
            OutboxEventStatus::Pending
        );
        assert_eq!(
            OutboxEventStatus::parse("claimed")?,
            OutboxEventStatus::Claimed
        );
        assert_eq!(
            OutboxEventStatus::parse("delivered")?,
            OutboxEventStatus::Delivered
        );
        let bad_status = OutboxEventStatus::parse("secret-status");
        assert!(
            matches!(bad_status, Err(PgStoreError::WireProtocol(ref m)) if !m.contains("secret-status"))
        );
        assert!(matches!(
            map_floor_write_err(PgStoreError::ServerError {
                sqlstate: SQLSTATE_UNIQUE_VIOLATION.to_owned(),
                message: "dup".to_owned(),
            }),
            PgStoreError::TrustFloorRejected(_)
        ));
        assert_eq!(
            map_floor_write_err(PgStoreError::ConnectionPoisoned),
            PgStoreError::ConnectionPoisoned
        );

        // retry_serializable exhausts after MAX_SERIALIZATION_RETRIES + 1 attempts.
        let mut attempts = 0_usize;
        let retry_res: Result<(), PgStoreError> = retry_serializable(|| {
            attempts += 1;
            Err(PgStoreError::SerializationConflict)
        });
        assert_eq!(retry_res, Err(PgStoreError::SerializationConflict));
        assert_eq!(attempts, MAX_SERIALIZATION_RETRIES + 1);

        // PgMonotonicFloorStore error paths: bad hex, fenced prepare/commit, wrong tenant, low replay epoch.
        let bad_hex_row = QueryResult {
            rows: vec![PgRow::new(vec![
                Some("1".to_owned()),
                Some("not-sha512-hex".to_owned()),
            ])],
            command_tag: "SELECT 1".to_owned(),
        };
        let floor_store = PgMonotonicFloorStore::try_new(
            MiniPgConn::with_results(RuntimeRole::App, vec![Ok(bad_hex_row)])?,
            ctx.clone(),
        )?;
        assert!(matches!(
            floor_store.current_floor(&other_tenant),
            Err(PgStoreError::TrustFloorRejected(_))
        ));
        assert!(matches!(
            floor_store.current_floor(ctx.tenant_id()),
            Err(PgStoreError::WireProtocol(_))
        ));
        let cp_other = FloorCheckpoint {
            tenant_id: other_tenant.clone(),
            epoch: 1,
            state_digest: Sha512Digest::from_bytes([1u8; 64]),
        };
        assert!(matches!(
            floor_store.prepare_advance(&cp_other, 1, 1),
            Err(PgStoreError::TrustFloorRejected(_))
        ));

        let fenced_row = QueryResult {
            rows: vec![PgRow::new(vec![
                Some("t".to_owned()),
                Some("5".to_owned()),
                Some("ReplayRequired".to_owned()),
                Some("2".to_owned()),
            ])],
            command_tag: "SELECT 1".to_owned(),
        };
        let mut fenced = PgMonotonicFloorStore::try_new(
            MiniPgConn::with_results(
                RuntimeRole::App,
                vec![
                    Ok(fenced_row.clone()), // prepare_advance fence read
                    Ok(fenced_row.clone()), // commit_anchored_advance fence read
                    Ok(fenced_row),         // complete_anchored_replay fence read
                ],
            )?,
            ctx.clone(),
        )?;
        let cp_same = FloorCheckpoint {
            tenant_id: ctx.tenant_id().clone(),
            epoch: 3,
            state_digest: Sha512Digest::from_bytes([3u8; 64]),
        };
        assert!(matches!(
            fenced.prepare_advance(&cp_same, 1, 1),
            Err(PgStoreError::ExecutionFenced(_))
        ));
        let pending_same = PendingAdvance {
            tenant_id: ctx.tenant_id().clone(),
            trust_root_id: 1,
            role_id: 1,
            sequence: 3,
            checkpoint_digest: Sha512Digest::from_bytes([3u8; 64]),
        };
        assert!(matches!(
            fenced.commit_anchored_advance(&pending_same, &AnchorAckState::absent()),
            Err(PgStoreError::ExecutionFenced(_))
        ));
        let ack_low = AnchorAckState::asserted_verified(
            munio_contracts::ports::AnchorAckRecord::asserted_verified(
                ctx.tenant_id().clone(),
                1,
                1,
                3,
                Sha512Digest::from_bytes([3u8; 64]),
            ),
        );
        assert!(matches!(
            fenced.complete_anchored_replay(&pending_same, &ack_low),
            Err(PgStoreError::TrustFloorRejected(_))
        ));
        assert!(!fenced.audit_sink().snapshot()?.is_empty());
        assert!(!fenced.drain_journal()?.is_empty());

        // PgDurableReceiptStore: invalid tenant, invalid limit, bad persisted receipt_id.
        let bad_receipt_rows = QueryResult {
            rows: vec![PgRow::new(vec![
                Some("1".to_owned()),
                Some(String::new()),
                Some("1".to_owned()),
                Some(Sha512Digest::from_bytes([4u8; 64]).to_hex()),
            ])],
            command_tag: "SELECT 1".to_owned(),
        };
        let mut receipt_store = PgDurableReceiptStore::try_new(
            MiniPgConn::with_results(RuntimeRole::App, vec![Ok(bad_receipt_rows)])?,
            ctx.clone(),
        )?;
        let rcpt_id =
            ReceiptId::parse("rcpt-1").map_err(|e| PgStoreError::InvalidInput(e.to_string()))?;
        let bad_rec = ReceiptRecord::new(
            rcpt_id.clone(),
            other_tenant.clone(),
            1,
            Sha512Digest::from_bytes([4u8; 64]),
        );
        assert!(matches!(
            receipt_store.append_idempotent(bad_rec),
            Err(PgStoreError::InvalidInput(_))
        ));
        assert!(matches!(
            receipt_store.contains(&other_tenant, &rcpt_id),
            Err(PgStoreError::InvalidInput(_))
        ));
        assert!(matches!(
            receipt_store.list_receipts(&other_tenant),
            Err(PgStoreError::InvalidInput(_))
        ));
        assert!(matches!(
            receipt_store.list_receipts_page(ctx.tenant_id(), 0, 0),
            Err(PgStoreError::InvalidInput(_))
        ));
        assert!(matches!(
            receipt_store.list_receipts_page(ctx.tenant_id(), 0, MAX_RECEIPT_PAGE_SIZE + 1),
            Err(PgStoreError::InvalidInput(_))
        ));
        assert!(matches!(
            receipt_store.list_receipts(ctx.tenant_id()),
            Err(PgStoreError::WireProtocol(_))
        ));
        assert!(!receipt_store.audit_sink().snapshot()?.is_empty());
        assert!(!receipt_store.drain_journal()?.is_empty());

        // PgOutboxStore: invalid inputs + bad numeric columns.
        let outbox_ctx = PgStoreContext::new(
            RuntimeRole::WorkerOutbox,
            resolved.clone(),
            action.clone(),
            None,
            good_salt.clone(),
        )?;
        let bad_exp_row = QueryResult {
            rows: vec![PgRow::new(vec![
                Some("ev-1".to_owned()),
                Some("kind".to_owned()),
                Some("abcd".to_owned()),
                Some("claimed".to_owned()),
                Some("not-an-i64".to_owned()),
                Some("wk-1".to_owned()),
                Some("1200".to_owned()),
            ])],
            command_tag: "SELECT 1".to_owned(),
        };
        let bad_lease_row = QueryResult {
            rows: vec![PgRow::new(vec![
                Some("ev-1".to_owned()),
                Some("kind".to_owned()),
                Some("abcd".to_owned()),
                Some("claimed".to_owned()),
                Some("1200".to_owned()),
                Some("wk-1".to_owned()),
                Some("bad-lease".to_owned()),
            ])],
            command_tag: "SELECT 1".to_owned(),
        };
        let mut outbox = PgOutboxStore::try_new(
            MiniPgConn::with_results(RuntimeRole::WorkerOutbox, vec![Ok(bad_exp_row)])?,
            outbox_ctx.clone(),
        )?;
        assert!(matches!(
            outbox.enqueue(&NewOutboxEvent {
                tenant_id: other_tenant.clone(),
                event_id: "ev-1".to_owned(),
                event_kind: "k".to_owned(),
                payload_digest: "d".to_owned(),
                expires_at_unix_secs: 100,
            }),
            Err(PgStoreError::InvalidInput(_))
        ));
        assert!(matches!(
            outbox.enqueue(&NewOutboxEvent {
                tenant_id: ctx.tenant_id().clone(),
                event_id: "ev-1".to_owned(),
                event_kind: String::new(),
                payload_digest: "d".to_owned(),
                expires_at_unix_secs: 100,
            }),
            Err(PgStoreError::InvalidInput(_))
        ));
        assert!(matches!(
            outbox.enqueue(&NewOutboxEvent {
                tenant_id: ctx.tenant_id().clone(),
                event_id: "ev-1".to_owned(),
                event_kind: "k".to_owned(),
                payload_digest: String::new(),
                expires_at_unix_secs: 100,
            }),
            Err(PgStoreError::InvalidInput(_))
        ));
        assert!(matches!(
            outbox.claim_pending("", 100, 60, 5),
            Err(PgStoreError::InvalidInput(_))
        ));
        assert!(matches!(
            outbox.claim_pending("wk-1", 100, 0, 5),
            Err(PgStoreError::InvalidInput(_))
        ));
        assert!(matches!(
            outbox.claim_pending("wk-1", 100, 60, 0),
            Err(PgStoreError::InvalidInput(_))
        ));
        assert!(matches!(
            outbox.claim_pending("wk-1", i64::MAX, 10, 5),
            Err(PgStoreError::InvalidInput(_))
        ));
        assert!(matches!(
            outbox.claim_pending("wk-1", 100, 60, 5),
            Err(PgStoreError::WireProtocol(_))
        ));
        // Expected domain/decode errors roll back cleanly via run_in_tx without poisoning.
        assert!(outbox.claim_pending("wk-1", 100, 60, 5)?.is_empty());
        let mut outbox_lease = PgOutboxStore::try_new(
            MiniPgConn::with_results(RuntimeRole::WorkerOutbox, vec![Ok(bad_lease_row)])?,
            outbox_ctx,
        )?;
        assert!(matches!(
            outbox_lease.claim_pending("wk-1", 100, 60, 5),
            Err(PgStoreError::WireProtocol(_))
        ));
        assert!(matches!(
            outbox_lease.mark_delivered("", "ev-1"),
            Err(PgStoreError::InvalidInput(_))
        ));
        assert!(matches!(
            outbox_lease.mark_delivered("wk-1", ""),
            Err(PgStoreError::InvalidInput(_))
        ));
        assert!(!outbox.audit_sink().snapshot()?.is_empty());
        assert!(!outbox.drain_journal()?.is_empty());
        assert!(!outbox_lease.audit_sink().snapshot()?.is_empty());
        assert!(!outbox_lease.drain_journal()?.is_empty());

        // PgIdempotencyStore: invalid inputs + purge_expired.
        let retention_ctx = PgStoreContext::new(
            RuntimeRole::WorkerRetention,
            resolved,
            action,
            None,
            good_salt,
        )?;
        let mut idem = PgIdempotencyStore::try_new(
            MiniPgConn::with_results(RuntimeRole::WorkerRetention, vec![])?,
            retention_ctx,
        )?;
        assert!(matches!(
            idem.record_idempotent(&IdempotencyOutcomeRecord {
                tenant_id: other_tenant,
                idempotency_key: "k".to_owned(),
                request_digest: "r".to_owned(),
                response_digest: "s".to_owned(),
                expires_at_unix_secs: 100,
            }),
            Err(PgStoreError::InvalidInput(_))
        ));
        assert!(matches!(
            idem.record_idempotent(&IdempotencyOutcomeRecord {
                tenant_id: ctx.tenant_id().clone(),
                idempotency_key: String::new(),
                request_digest: "r".to_owned(),
                response_digest: "s".to_owned(),
                expires_at_unix_secs: 100,
            }),
            Err(PgStoreError::InvalidInput(_))
        ));
        idem.purge_expired(200)?;
        assert!(!idem.audit_sink().snapshot()?.is_empty());
        assert!(!idem.drain_journal()?.is_empty());

        // Non-committed ack leaves DB clean and tenant mismatch fails closed.
        let mut floor2 = PgMonotonicFloorStore::try_new(
            MiniPgConn::with_results(RuntimeRole::App, vec![])?,
            ctx.clone(),
        )?;
        let p_other = PendingAdvance {
            tenant_id: TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789cc")?,
            trust_root_id: 1,
            role_id: 1,
            sequence: 1,
            checkpoint_digest: Sha512Digest::from_bytes([9u8; 64]),
        };
        assert!(matches!(
            floor2.commit_anchored_advance(&p_other, &AnchorAckState::absent()),
            Err(PgStoreError::TrustFloorRejected(_))
        ));
        assert!(matches!(
            floor2.complete_anchored_replay(&p_other, &AnchorAckState::absent()),
            Err(PgStoreError::TrustFloorRejected(_))
        ));
        let p_same = PendingAdvance {
            tenant_id: ctx.tenant_id().clone(),
            trust_root_id: 1,
            role_id: 1,
            sequence: 1,
            checkpoint_digest: Sha512Digest::from_bytes([9u8; 64]),
        };
        assert_eq!(
            floor2.commit_anchored_advance(&p_same, &AnchorAckState::absent())?,
            AdvanceOutcome::Pending
        );
        assert!(matches!(
            floor2.complete_anchored_replay(&p_same, &AnchorAckState::absent()),
            Err(PgStoreError::TrustFloorRejected(_))
        ));

        // Non-monotonic receipt cursor rejected by list_receipts (full page ending at seq 0).
        let page_len = usize::try_from(DEFAULT_RECEIPT_PAGE_SIZE)
            .map_err(|_| PgStoreError::InvalidInput("page size overflow".to_owned()))?;
        let digest_hex = Sha512Digest::from_bytes([5u8; 64]).to_hex();
        let zero_cursor_page = QueryResult {
            rows: (0..page_len)
                .map(|idx| {
                    PgRow::new(vec![
                        Some("0".to_owned()),
                        Some(format!("rcpt-zero-{idx}")),
                        Some("1".to_owned()),
                        Some(digest_hex.clone()),
                    ])
                })
                .collect(),
            command_tag: format!("SELECT {page_len}"),
        };
        let receipt_non_mono = PgDurableReceiptStore::try_new(
            MiniPgConn::with_results(RuntimeRole::App, vec![Ok(zero_cursor_page)])?,
            ctx.clone(),
        )?;
        assert!(matches!(
            receipt_non_mono.list_receipts(ctx.tenant_id()),
            Err(PgStoreError::WireProtocol(_))
        ));

        // Exact maximum page size boundary succeeds on list_receipts_page.
        let receipt_max_page = PgDurableReceiptStore::try_new(
            MiniPgConn::with_results(
                RuntimeRole::App,
                vec![Ok(QueryResult {
                    rows: Vec::new(),
                    command_tag: "SELECT 0".to_owned(),
                })],
            )?,
            ctx.clone(),
        )?;
        let (empty_rows, empty_next) =
            receipt_max_page.list_receipts_page(ctx.tenant_id(), 0, MAX_RECEIPT_PAGE_SIZE)?;
        assert!(empty_rows.is_empty());
        assert_eq!(empty_next, None);

        // Multi-page monotonic keyset pagination runs inside ONE REPEATABLE READ snapshot.
        let page1 = QueryResult {
            rows: (1..=page_len)
                .map(|idx| {
                    PgRow::new(vec![
                        Some(idx.to_string()),
                        Some(format!("rcpt-p1-{idx}")),
                        Some("1".to_owned()),
                        Some(digest_hex.clone()),
                    ])
                })
                .collect(),
            command_tag: format!("SELECT {page_len}"),
        };
        let page2 = QueryResult {
            rows: vec![PgRow::new(vec![
                Some((page_len + 1).to_string()),
                Some("rcpt-p2-last".to_owned()),
                Some("1".to_owned()),
                Some(digest_hex),
            ])],
            command_tag: "SELECT 1".to_owned(),
        };
        let receipt_multi_page = PgDurableReceiptStore::try_new(
            MiniPgConn::with_results(RuntimeRole::App, vec![Ok(page1), Ok(page2)])?,
            ctx.clone(),
        )?;
        let all_receipts = receipt_multi_page.list_receipts(ctx.tenant_id())?;
        assert_eq!(all_receipts.len(), page_len + 1);
        {
            let guard = lock_conn(&receipt_multi_page.conn)?;
            let tx_begins: Vec<&str> = guard
                .connection()
                .begin_sqls
                .iter()
                .filter(|s| *s != "BEGIN")
                .map(String::as_str)
                .collect();
            assert_eq!(tx_begins, vec![TxIsolation::RepeatableRead.begin_sql()]);
        }

        // Clean connection reuse after TrustFloorRejected (23505 unique violation) inside
        // persist_checkpoint_serializable.
        let mut floor_reuse = PgMonotonicFloorStore::try_new(
            MiniPgConn::with_results(
                RuntimeRole::App,
                vec![
                    Ok(QueryResult::default()), // is_execution_fenced()
                    Ok(QueryResult::default()), // in-tx fence read
                    Ok(QueryResult::default()), // latest floor read (None)
                    Err(PgStoreError::ServerError {
                        sqlstate: SQLSTATE_UNIQUE_VIOLATION.to_owned(),
                        message: "duplicate epoch".to_owned(),
                    }), // InsertTrustFloor -> TrustFloorRejected + clean ROLLBACK
                    Ok(QueryResult::default()), // subsequent current_floor succeeds on healthy conn
                ],
            )?,
            ctx.clone(),
        )?;
        let ack_reuse = AnchorAckState::asserted_verified(
            munio_contracts::ports::AnchorAckRecord::asserted_verified(
                ctx.tenant_id().clone(),
                1,
                1,
                1,
                Sha512Digest::from_bytes([7u8; 64]),
            ),
        );
        let p_reuse = PendingAdvance {
            tenant_id: ctx.tenant_id().clone(),
            trust_root_id: 1,
            role_id: 1,
            sequence: 1,
            checkpoint_digest: Sha512Digest::from_bytes([7u8; 64]),
        };
        assert!(matches!(
            floor_reuse.commit_anchored_advance(&p_reuse, &ack_reuse),
            Err(PgStoreError::TrustFloorRejected(_))
        ));
        assert_eq!(floor_reuse.current_floor(ctx.tenant_id())?, None);

        // GuardSalt redacts Debug output and scrubs its backing bytes on drop.
        let salt = GuardSalt(vec![0xAB; 24]);
        assert_eq!(format!("{salt:?}"), "[REDACTED]");
        crate::scram::reset_scrub_observer();
        drop(salt);
        assert_eq!(crate::scram::scrub_observer_stats(), (1, 24));

        // Restore admission cross-checks live local DB state when the anchor matches backup metadata:
        // (a) empty local DB with backup_epoch > 0 -> ReplayRequired,
        // (b) local DB behind backup_epoch -> ReplayRequired,
        // (c) local DB at backup_epoch with mismatched digest -> DigestMismatch,
        // (d) local DB at backup_epoch with matching digest -> Admit.
        let backup_digest = Sha512Digest::from_bytes([0x42; 64]);
        let wrong_digest = Sha512Digest::from_bytes([0x99; 64]);
        let fresh_anchor = RestoreAnchorRead::AssertedFreshVerified {
            tenant_id: ctx.tenant_id().clone(),
            anchor_epoch: 5,
            anchor_digest: backup_digest,
            replay_chain: munio_kernel::trust::AssertedReplayChain::Incomplete,
        };
        let mut restore_store = PgMonotonicFloorStore::try_new(
            MiniPgConn::with_results(
                RuntimeRole::App,
                vec![
                    // (a) None local DB + upsert fence
                    Ok(QueryResult::default()),
                    Ok(QueryResult::default()),
                    // (b) local DB at epoch 3 + upsert fence
                    Ok(QueryResult {
                        rows: vec![PgRow::new(vec![
                            Some("3".to_owned()),
                            Some(wrong_digest.to_hex()),
                        ])],
                        command_tag: "SELECT 1".to_owned(),
                    }),
                    Ok(QueryResult::default()),
                    // (c) local DB at epoch 5 with mismatched digest + upsert fence
                    Ok(QueryResult {
                        rows: vec![PgRow::new(vec![
                            Some("5".to_owned()),
                            Some(wrong_digest.to_hex()),
                        ])],
                        command_tag: "SELECT 1".to_owned(),
                    }),
                    Ok(QueryResult::default()),
                    // (d) local DB at epoch 5 with exact matching digest + upsert fence
                    Ok(QueryResult {
                        rows: vec![PgRow::new(vec![
                            Some("5".to_owned()),
                            Some(backup_digest.to_hex()),
                        ])],
                        command_tag: "SELECT 1".to_owned(),
                    }),
                    Ok(QueryResult::default()),
                    // (e) genesis backup_epoch == 0 with empty local DB + upsert fence -> Admit
                    Ok(QueryResult::default()),
                    Ok(QueryResult::default()),
                ],
            )?,
            ctx.clone(),
        )?;
        assert_eq!(
            restore_store.admit_restore(ctx.tenant_id(), 5, &backup_digest, &fresh_anchor)?,
            RestoreDecision::ReplayRequired
        );
        assert_eq!(
            restore_store.admit_restore(ctx.tenant_id(), 5, &backup_digest, &fresh_anchor)?,
            RestoreDecision::ReplayRequired
        );
        assert_eq!(
            restore_store.admit_restore(ctx.tenant_id(), 5, &backup_digest, &fresh_anchor)?,
            RestoreDecision::DigestMismatch
        );
        assert_eq!(
            restore_store.admit_restore(ctx.tenant_id(), 5, &backup_digest, &fresh_anchor)?,
            RestoreDecision::Admit
        );
        let genesis_anchor = RestoreAnchorRead::AssertedFreshVerified {
            tenant_id: ctx.tenant_id().clone(),
            anchor_epoch: 0,
            anchor_digest: backup_digest,
            replay_chain: munio_kernel::trust::AssertedReplayChain::Incomplete,
        };
        assert_eq!(
            restore_store.admit_restore(ctx.tenant_id(), 0, &backup_digest, &genesis_anchor)?,
            RestoreDecision::Admit
        );

        // Concurrent trust-floor head CAS returning 0 rows fails closed on both commit and replay.
        let mut floor_head_race = PgMonotonicFloorStore::try_new(
            MiniPgConn::with_results(
                RuntimeRole::App,
                vec![
                    Ok(QueryResult::default()), // is_execution_fenced
                    Ok(QueryResult::default()), // in-tx fence read
                    Ok(QueryResult::default()), // latest floor read (None)
                    Ok(QueryResult::default()), // InsertTrustFloor returns 0 rows (head race)
                    Ok(QueryResult::default()), // replay fence read
                    Ok(QueryResult::default()), // replay latest floor read (None)
                    Ok(QueryResult::default()), // replay InsertTrustFloor returns 0 rows
                ],
            )?,
            ctx.clone(),
        )?;
        assert!(matches!(
            floor_head_race.commit_anchored_advance(&p_reuse, &ack_reuse),
            Err(PgStoreError::TrustFloorRejected(_))
        ));
        assert!(matches!(
            floor_head_race.complete_anchored_replay(&p_reuse, &ack_reuse),
            Err(PgStoreError::TrustFloorRejected(_))
        ));

        // Fenced anchored replay enforces strict `anchor_cp.epoch < fence.required_epoch`:
        // below-fence epoch (4 < 5) fails closed while exact-fence (5 == 5) and above-fence
        // (6 > 5) epochs succeed and clear the fence.
        let fenced_at_5 = || QueryResult {
            rows: vec![PgRow::new(vec![
                Some("t".to_owned()),
                Some("5".to_owned()),
                Some("replay-required".to_owned()),
                Some("5".to_owned()),
            ])],
            command_tag: "SELECT 1".to_owned(),
        };
        let mut floor_fenced_replay = PgMonotonicFloorStore::try_new(
            MiniPgConn::with_results(
                RuntimeRole::App,
                vec![
                    // sequence 4 < required_epoch 5 -> rejected before reading floor
                    Ok(fenced_at_5()),
                    // sequence 5 == required_epoch 5 -> admitted and clears fence
                    Ok(fenced_at_5()),
                    Ok(QueryResult::default()),
                    Ok(QueryResult {
                        rows: vec![PgRow::new(vec![Some("5".to_owned())])],
                        command_tag: "INSERT 0 1".to_owned(),
                    }),
                    Ok(QueryResult::default()),
                    // sequence 6 > required_epoch 5 -> admitted and clears fence
                    Ok(fenced_at_5()),
                    Ok(QueryResult::default()),
                    Ok(QueryResult {
                        rows: vec![PgRow::new(vec![Some("6".to_owned())])],
                        command_tag: "INSERT 0 1".to_owned(),
                    }),
                    Ok(QueryResult::default()),
                ],
            )?,
            ctx.clone(),
        )?;
        let mk_replay = |seq: u64, byte: u8| {
            let digest = Sha512Digest::from_bytes([byte; 64]);
            let pending = PendingAdvance {
                tenant_id: ctx.tenant_id().clone(),
                trust_root_id: 1,
                role_id: 1,
                sequence: seq,
                checkpoint_digest: digest,
            };
            let ack = AnchorAckState::asserted_verified(
                munio_contracts::ports::AnchorAckRecord::asserted_verified(
                    ctx.tenant_id().clone(),
                    1,
                    1,
                    seq,
                    digest,
                ),
            );
            (pending, ack)
        };
        let (p4, a4) = mk_replay(4, 0x44);
        assert!(matches!(
            floor_fenced_replay.complete_anchored_replay(&p4, &a4),
            Err(PgStoreError::TrustFloorRejected(_))
        ));
        let (p5, a5) = mk_replay(5, 0x55);
        floor_fenced_replay.complete_anchored_replay(&p5, &a5)?;
        let (p6, a6) = mk_replay(6, 0x66);
        floor_fenced_replay.complete_anchored_replay(&p6, &a6)?;

        // InsertReceipt must return exactly 1 row with a positive allocated seq.
        let mut rcpt_seq_check = PgDurableReceiptStore::try_new(
            MiniPgConn::with_results(
                RuntimeRole::App,
                vec![
                    Ok(QueryResult::default()), // SelectReceiptById -> empty
                    Ok(QueryResult::default()), // InsertReceipt -> 0 rows (rejected)
                    Ok(QueryResult::default()), // SelectReceiptById -> empty
                    Ok(QueryResult {
                        rows: vec![PgRow::new(vec![Some("0".to_owned())])],
                        command_tag: "INSERT 0 1".to_owned(),
                    }), // InsertReceipt -> seq 0 (rejected)
                    Ok(QueryResult::default()), // SelectReceiptById -> empty
                    Ok(QueryResult {
                        rows: vec![PgRow::new(vec![Some("1".to_owned())])],
                        command_tag: "INSERT 0 1".to_owned(),
                    }), // InsertReceipt -> seq 1 (accepted)
                ],
            )?,
            ctx.clone(),
        )?;
        let good_rcpt = ReceiptRecord::new(
            rcpt_id,
            ctx.tenant_id().clone(),
            1,
            Sha512Digest::from_bytes([4u8; 64]),
        );
        assert!(matches!(
            rcpt_seq_check.append_idempotent(good_rcpt.clone()),
            Err(PgStoreError::WireProtocol(_))
        ));
        assert!(matches!(
            rcpt_seq_check.append_idempotent(good_rcpt.clone()),
            Err(PgStoreError::WireProtocol(_))
        ));
        assert!(rcpt_seq_check.append_idempotent(good_rcpt)?);

        // claim_pending deterministically sorts returned outbox events by bytewise event_id
        // even when PostgreSQL UPDATE ... FROM ... RETURNING yields rows out of order.
        let (outbox_resolved, outbox_action) =
            build_resolved("0193a8b2-7c4d-7e01-8a9b-0123456789ee")?;
        let outbox_worker_ctx = PgStoreContext::new(
            RuntimeRole::WorkerOutbox,
            outbox_resolved,
            outbox_action,
            None,
            vec![0x66u8; 16],
        )?;
        let outbox_rows = vec![
            PgRow::new(vec![
                Some("evt-z".to_owned()),
                Some("policy.applied".to_owned()),
                Some("aa".repeat(64)),
                Some("claimed".to_owned()),
                Some("500".to_owned()),
                Some("worker-1".to_owned()),
                Some("130".to_owned()),
            ]),
            PgRow::new(vec![
                Some("evt-b".to_owned()),
                Some("policy.applied".to_owned()),
                Some("bb".repeat(64)),
                Some("claimed".to_owned()),
                Some("500".to_owned()),
                Some("worker-1".to_owned()),
                Some("130".to_owned()),
            ]),
            PgRow::new(vec![
                Some("evt-a".to_owned()),
                Some("policy.applied".to_owned()),
                Some("cc".repeat(64)),
                Some("claimed".to_owned()),
                Some("500".to_owned()),
                Some("worker-1".to_owned()),
                Some("130".to_owned()),
            ]),
        ];
        let mut outbox_store = PgOutboxStore::try_new(
            MiniPgConn::with_results(
                RuntimeRole::WorkerOutbox,
                vec![Ok(QueryResult {
                    rows: outbox_rows,
                    command_tag: "UPDATE 3".to_owned(),
                })],
            )?,
            outbox_worker_ctx,
        )?;
        let claimed = outbox_store.claim_pending("worker-1", 100, 30, 10)?;
        let claimed_ids: Vec<&str> = claimed.iter().map(|r| r.event_id.as_str()).collect();
        assert_eq!(claimed_ids, vec!["evt-a", "evt-b", "evt-z"]);
        Ok(())
    }
}

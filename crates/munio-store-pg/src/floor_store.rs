//! PostgreSQL persistence stores built exclusively on [`TenantTx`]:
//! - [`PgMonotonicFloorStore`] implementing [`MonotonicFloorStore`] with fail-closed direct
//!   advance, anchor-first two-phase verification via [`munio_kernel::trust::commit_advance`],
//!   and restore admission / execution fencing via [`munio_kernel::trust::restore_admission`].
//! - [`PgDurableReceiptStore`] implementing [`DurableReceiptStore`] with tenant-scoped idempotent
//!   replay and conflicting-duplicate rejection.
//! - [`PgOutboxStore`] and [`PgIdempotencyStore`] enforcing runtime role boundaries.

use std::sync::Mutex;

use munio_contracts::digest::Sha512Digest;
use munio_contracts::ids::TenantId;
use munio_contracts::ports::{
    DurableReceiptStore, FloorCheckpoint, MonotonicFloorStore, ReceiptId, ReceiptRecord,
};
use munio_kernel::trust::{
    AdvanceOutcome, AnchorAckState, PendingAdvance, RestoreAnchorRead, RestoreDecision,
    commit_advance, evaluate_trust_floor, restore_admission,
};
use munio_tenancy::hierarchy::OrgUnitId;
use munio_tenancy::identity::{ActionScope, ResolvedTenantContext};

use crate::error::{PgStoreError, SQLSTATE_UNIQUE_VIOLATION};
use crate::guc_audit::GuardJournalEntry;
use crate::roles::RuntimeRole;
use crate::tenant_tx::{
    MAX_GUARD_SALT_LEN, MIN_GUARD_SALT_LEN, QueryTemplate, TenantTx, TxIsolation,
};
use crate::wire::PgConnection;

/// Validated execution context passed to PostgreSQL stores for opening [`TenantTx`] instances.
#[derive(Debug, Clone)]
pub struct PgStoreContext {
    role: RuntimeRole,
    resolved: ResolvedTenantContext,
    action: ActionScope,
    target_org_unit: Option<OrgUnitId>,
    guard_salt: Vec<u8>,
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
            guard_salt,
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
        conn: &'conn mut C,
        isolation: TxIsolation,
    ) -> Result<TenantTx<'conn, C>, PgStoreError> {
        TenantTx::begin(
            conn,
            self.role,
            &self.resolved,
            &self.action,
            self.target_org_unit.as_ref(),
            &self.guard_salt,
            isolation,
        )
    }
}

fn decode_sha512_hex(raw: &str) -> Result<Sha512Digest, PgStoreError> {
    Sha512Digest::from_hex(raw).map_err(|err| {
        PgStoreError::WireProtocol(format!("invalid SHA-512 hex digest `{raw}`: {err}"))
    })
}

fn lock_conn<C>(mutex: &Mutex<C>) -> Result<std::sync::MutexGuard<'_, C>, PgStoreError> {
    mutex.lock().map_err(|_| PgStoreError::ConnectionPoisoned)
}

/// PostgreSQL monotonic trust-floor store enforcing anchor-first two-phase commits and
/// restore-admission execution fencing.
pub struct PgMonotonicFloorStore<C: PgConnection> {
    conn: Mutex<C>,
    ctx: PgStoreContext,
    execution_fenced: bool,
    journal: Mutex<Vec<GuardJournalEntry>>,
}

impl<C: PgConnection> PgMonotonicFloorStore<C> {
    /// Construct a new [`PgMonotonicFloorStore`] bound to `ctx`.
    #[must_use]
    pub const fn new(conn: C, ctx: PgStoreContext) -> Self {
        Self {
            conn: Mutex::new(conn),
            ctx,
            execution_fenced: false,
            journal: Mutex::new(Vec::new()),
        }
    }

    /// Returns `true` when the store is execution-fenced after a refused or trailing restore
    /// admission and requires anchored replay before resuming writes.
    #[must_use]
    pub const fn is_execution_fenced(&self) -> bool {
        self.execution_fenced
    }

    /// Snapshot all recorded per-statement guard journal entries emitted by this store.
    ///
    /// # Errors
    ///
    /// Returns [`PgStoreError::ConnectionPoisoned`] if the internal lock is poisoned.
    pub fn drain_journal(&self) -> Result<Vec<GuardJournalEntry>, PgStoreError> {
        let mut guard = self
            .journal
            .lock()
            .map_err(|_| PgStoreError::ConnectionPoisoned)?;
        Ok(core::mem::take(&mut *guard))
    }

    fn record_journal(&self, entries: Vec<GuardJournalEntry>) -> Result<(), PgStoreError> {
        let mut guard = self
            .journal
            .lock()
            .map_err(|_| PgStoreError::ConnectionPoisoned)?;
        guard.extend(entries);
        Ok(())
    }

    /// Validate `next` against the current persisted floor and construct a [`PendingAdvance`]
    /// ready for independent freshness-anchor acknowledgement.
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
        if self.execution_fenced {
            return Err(PgStoreError::ExecutionFenced(
                "store is fenced pending anchored restore replay".to_owned(),
            ));
        }
        if &next.tenant_id != self.ctx.tenant_id() {
            return Err(PgStoreError::TrustFloorRejected(
                "candidate checkpoint tenant_id does not match bound context".to_owned(),
            ));
        }
        let current = self.current_floor(&next.tenant_id)?;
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

    /// Commit a prepared [`PendingAdvance`] locally inside a `SERIALIZABLE` [`TenantTx`] if and
    /// only if [`commit_advance`] returns [`AdvanceOutcome::Committed`].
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
        if self.execution_fenced {
            return Err(PgStoreError::ExecutionFenced(
                "store is fenced pending anchored restore replay".to_owned(),
            ));
        }
        if &pending.tenant_id != self.ctx.tenant_id() {
            return Err(PgStoreError::TrustFloorRejected(
                "pending advance tenant_id does not match bound context".to_owned(),
            ));
        }
        let outcome = commit_advance(pending, ack);
        if outcome != AdvanceOutcome::Committed {
            return Ok(outcome);
        }
        self.persist_checkpoint_serializable(FloorCheckpoint {
            tenant_id: pending.tenant_id.clone(),
            epoch: pending.sequence,
            state_digest: pending.checkpoint_digest,
        })?;
        Ok(AdvanceOutcome::Committed)
    }

    /// Evaluate restore admission against the independent freshness anchor.
    ///
    /// Any decision other than [`RestoreDecision::Admit`] engages the execution fence so writes
    /// remain blocked until [`Self::complete_anchored_replay`] advances the store to the anchored
    /// checkpoint.
    ///
    /// # Errors
    ///
    /// Returns a storage error if reading the local floor fails.
    pub fn admit_restore(
        &mut self,
        backup_tenant: &TenantId,
        backup_epoch: u64,
        backup_digest: &Sha512Digest,
        anchor_read: &RestoreAnchorRead,
    ) -> Result<RestoreDecision, PgStoreError> {
        let local_epoch = self
            .current_floor(self.ctx.tenant_id())?
            .map_or(0, |cp| cp.epoch);
        let decision = restore_admission(
            self.ctx.tenant_id(),
            backup_tenant,
            backup_epoch,
            backup_digest,
            local_epoch,
            anchor_read,
        );
        self.execution_fenced = decision != RestoreDecision::Admit;
        Ok(decision)
    }

    /// Complete an anchored restore replay after a [`RestoreDecision::ReplayRequired`] fence,
    /// persisting the verified anchor checkpoint and lifting the execution fence only once commit
    /// succeeds.
    ///
    /// # Errors
    ///
    /// Returns [`PgStoreError::TrustFloorRejected`] if `ack` does not commit `pending`, or a
    /// storage error.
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
        let mut guard = lock_conn(&self.conn)?;
        let mut tx = self.ctx.begin_tx(&mut *guard, TxIsolation::Serializable)?;
        let current = read_latest_floor_in_tx(&mut tx, &anchor_cp.tenant_id)?;
        evaluate_trust_floor(current.as_ref(), Some(&anchor_cp), &anchor_cp)
            .map_err(|err| PgStoreError::TrustFloorRejected(err.to_string()))?;
        let epoch_str = anchor_cp.epoch.to_string();
        let digest_hex = anchor_cp.state_digest.to_hex();
        tx.execute(
            QueryTemplate::InsertTrustFloor,
            &[
                Some(anchor_cp.tenant_id.as_str()),
                Some(epoch_str.as_str()),
                Some(digest_hex.as_str()),
            ],
        )
        .map_err(map_floor_write_err)?;
        let entries = tx.commit()?;
        drop(guard);
        self.record_journal(entries)?;
        self.execution_fenced = false;
        Ok(())
    }

    fn persist_checkpoint_serializable(
        &self,
        checkpoint: FloorCheckpoint,
    ) -> Result<(), PgStoreError> {
        let mut guard = lock_conn(&self.conn)?;
        let mut tx = self.ctx.begin_tx(&mut *guard, TxIsolation::Serializable)?;
        let current = read_latest_floor_in_tx(&mut tx, &checkpoint.tenant_id)?;
        evaluate_trust_floor(current.as_ref(), Some(&checkpoint), &checkpoint)
            .map_err(|err| PgStoreError::TrustFloorRejected(err.to_string()))?;
        let epoch_str = checkpoint.epoch.to_string();
        let digest_hex = checkpoint.state_digest.to_hex();
        tx.execute(
            QueryTemplate::InsertTrustFloor,
            &[
                Some(checkpoint.tenant_id.as_str()),
                Some(epoch_str.as_str()),
                Some(digest_hex.as_str()),
            ],
        )
        .map_err(map_floor_write_err)?;
        let entries = tx.commit()?;
        drop(guard);
        self.record_journal(entries)?;
        Ok(())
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

impl<C: PgConnection> MonotonicFloorStore for PgMonotonicFloorStore<C> {
    type Error = PgStoreError;

    fn current_floor(&self, tenant_id: &TenantId) -> Result<Option<FloorCheckpoint>, Self::Error> {
        if tenant_id != self.ctx.tenant_id() {
            return Err(PgStoreError::TrustFloorRejected(
                "requested tenant_id does not match bound context".to_owned(),
            ));
        }
        let mut guard = lock_conn(&self.conn)?;
        let mut tx = self.ctx.begin_tx(&mut *guard, TxIsolation::ReadCommitted)?;
        let result = read_latest_floor_in_tx(&mut tx, tenant_id)?;
        let entries = tx.commit()?;
        drop(guard);
        self.record_journal(entries)?;
        Ok(result)
    }

    fn compare_and_advance(&mut self, _next: FloorCheckpoint) -> Result<(), Self::Error> {
        Err(PgStoreError::AnchorAcknowledgementRequired)
    }
}

/// PostgreSQL tenant-scoped durable idempotent receipt store built on [`TenantTx`].
pub struct PgDurableReceiptStore<C: PgConnection> {
    conn: Mutex<C>,
    ctx: PgStoreContext,
    journal: Mutex<Vec<GuardJournalEntry>>,
}

impl<C: PgConnection> PgDurableReceiptStore<C> {
    /// Construct a new [`PgDurableReceiptStore`] bound to `ctx`.
    #[must_use]
    pub const fn new(conn: C, ctx: PgStoreContext) -> Self {
        Self {
            conn: Mutex::new(conn),
            ctx,
            journal: Mutex::new(Vec::new()),
        }
    }

    /// Snapshot and drain all recorded per-statement guard journal entries.
    ///
    /// # Errors
    ///
    /// Returns [`PgStoreError::ConnectionPoisoned`] if the internal lock is poisoned.
    pub fn drain_journal(&self) -> Result<Vec<GuardJournalEntry>, PgStoreError> {
        let mut guard = self
            .journal
            .lock()
            .map_err(|_| PgStoreError::ConnectionPoisoned)?;
        Ok(core::mem::take(&mut *guard))
    }

    fn record_journal(&self, entries: Vec<GuardJournalEntry>) -> Result<(), PgStoreError> {
        let mut guard = self
            .journal
            .lock()
            .map_err(|_| PgStoreError::ConnectionPoisoned)?;
        guard.extend(entries);
        Ok(())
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
        let mut guard = lock_conn(&self.conn)?;
        let mut tx = self.ctx.begin_tx(&mut *guard, TxIsolation::Serializable)?;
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
            if stored_epoch == receipt.floor_epoch && stored_digest == receipt.payload_digest {
                let entries = tx.commit()?;
                drop(guard);
                self.record_journal(entries)?;
                return Ok(false);
            }
            let entries = tx.rollback()?;
            drop(guard);
            self.record_journal(entries)?;
            return Err(PgStoreError::ConflictingDuplicate {
                kind: "receipt",
                key: receipt.receipt_id.as_str().to_owned(),
            });
        }

        let epoch_str = receipt.floor_epoch.to_string();
        let digest_hex = receipt.payload_digest.to_hex();
        tx.execute(
            QueryTemplate::InsertReceipt,
            &[
                Some(receipt.tenant_id.as_str()),
                Some(receipt.receipt_id.as_str()),
                Some(epoch_str.as_str()),
                Some(digest_hex.as_str()),
            ],
        )?;
        let entries = tx.commit()?;
        drop(guard);
        self.record_journal(entries)?;
        Ok(true)
    }

    fn contains(&self, tenant_id: &TenantId, receipt_id: &ReceiptId) -> Result<bool, Self::Error> {
        if tenant_id != self.ctx.tenant_id() {
            return Err(PgStoreError::InvalidInput(
                "receipt lookup tenant_id does not match bound context".to_owned(),
            ));
        }
        let mut guard = lock_conn(&self.conn)?;
        let mut tx = self.ctx.begin_tx(&mut *guard, TxIsolation::ReadCommitted)?;
        let res = tx.execute(
            QueryTemplate::SelectReceiptById,
            &[Some(tenant_id.as_str()), Some(receipt_id.as_str())],
        )?;
        let found = !res.rows.is_empty();
        let entries = tx.commit()?;
        drop(guard);
        self.record_journal(entries)?;
        Ok(found)
    }

    fn list_receipts(&self, tenant_id: &TenantId) -> Result<Vec<ReceiptRecord>, Self::Error> {
        if tenant_id != self.ctx.tenant_id() {
            return Err(PgStoreError::InvalidInput(
                "receipt list tenant_id does not match bound context".to_owned(),
            ));
        }
        let mut guard = lock_conn(&self.conn)?;
        let mut tx = self.ctx.begin_tx(&mut *guard, TxIsolation::ReadCommitted)?;
        let res = tx.execute(QueryTemplate::ListReceipts, &[Some(tenant_id.as_str())])?;
        let mut out = Vec::with_capacity(res.rows.len());
        for row in &res.rows {
            let receipt_id = ReceiptId::parse(row.get_str(0)?).map_err(|err| {
                PgStoreError::WireProtocol(format!("invalid persisted receipt_id: {err}"))
            })?;
            let floor_epoch = row.get_u64(1)?;
            let payload_digest = decode_sha512_hex(row.get_str(2)?)?;
            out.push(ReceiptRecord::new(
                receipt_id,
                tenant_id.clone(),
                floor_epoch,
                payload_digest,
            ));
        }
        let entries = tx.commit()?;
        drop(guard);
        self.record_journal(entries)?;
        Ok(out)
    }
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
    /// Delivery status (`pending` or `delivered`).
    pub status: String,
    /// Retention expiry Unix timestamp in seconds.
    pub expires_at_unix_secs: i64,
}

/// PostgreSQL transactional outbox store enforcing role boundaries (`munio_app` enqueues,
/// `munio_worker_outbox` claims and delivers, `munio_worker_retention` purges expired entries).
pub struct PgOutboxStore<C: PgConnection> {
    conn: Mutex<C>,
    ctx: PgStoreContext,
}

impl<C: PgConnection> PgOutboxStore<C> {
    /// Construct a new [`PgOutboxStore`] bound to `ctx`.
    #[must_use]
    pub const fn new(conn: C, ctx: PgStoreContext) -> Self {
        Self {
            conn: Mutex::new(conn),
            ctx,
        }
    }

    /// Enqueue a new outbox event inside a [`TenantTx`].
    ///
    /// # Errors
    ///
    /// Returns [`PgStoreError::InvalidInput`], [`PgStoreError::RoleOperationDenied`], or a storage
    /// error.
    pub fn enqueue(&mut self, event: &OutboxEventRecord) -> Result<(), PgStoreError> {
        if &event.tenant_id != self.ctx.tenant_id() || event.event_id.is_empty() {
            return Err(PgStoreError::InvalidInput(
                "invalid outbox event tenant_id or empty event_id".to_owned(),
            ));
        }
        let mut guard = lock_conn(&self.conn)?;
        let mut tx = self.ctx.begin_tx(&mut *guard, TxIsolation::ReadCommitted)?;
        let exp = event.expires_at_unix_secs.to_string();
        tx.execute(
            QueryTemplate::InsertOutboxEvent,
            &[
                Some(event.tenant_id.as_str()),
                Some(event.event_id.as_str()),
                Some(event.event_kind.as_str()),
                Some(event.payload_digest.as_str()),
                Some(event.status.as_str()),
                Some(exp.as_str()),
            ],
        )?;
        let _ = tx.commit()?;
        Ok(())
    }

    /// Claim up to `limit` pending outbox events for the bound tenant.
    ///
    /// # Errors
    ///
    /// Returns [`PgStoreError::InvalidInput`], [`PgStoreError::RoleOperationDenied`], or a storage
    /// error.
    pub fn claim_pending(&self, limit: u32) -> Result<Vec<OutboxEventRecord>, PgStoreError> {
        if limit == 0 {
            return Err(PgStoreError::InvalidInput(
                "claim_pending limit must be >= 1".to_owned(),
            ));
        }
        let mut guard = lock_conn(&self.conn)?;
        let mut tx = self.ctx.begin_tx(&mut *guard, TxIsolation::ReadCommitted)?;
        let limit_str = limit.to_string();
        let res = tx.execute(
            QueryTemplate::ClaimPendingOutboxEvents,
            &[
                Some(self.ctx.tenant_id().as_str()),
                Some(limit_str.as_str()),
            ],
        )?;
        let mut out = Vec::with_capacity(res.rows.len());
        for row in &res.rows {
            let exp_raw = row.get_str(4)?;
            let expires_at_unix_secs = exp_raw.parse::<i64>().map_err(|err| {
                PgStoreError::WireProtocol(format!(
                    "invalid expires_at_unix_secs `{exp_raw}`: {err}"
                ))
            })?;
            out.push(OutboxEventRecord {
                tenant_id: self.ctx.tenant_id().clone(),
                event_id: row.get_str(0)?.to_owned(),
                event_kind: row.get_str(1)?.to_owned(),
                payload_digest: row.get_str(2)?.to_owned(),
                status: row.get_str(3)?.to_owned(),
                expires_at_unix_secs,
            });
        }
        let _ = tx.commit()?;
        Ok(out)
    }

    /// Mark an outbox event as delivered (`munio_worker_outbox` role).
    ///
    /// # Errors
    ///
    /// Returns [`PgStoreError::InvalidInput`], [`PgStoreError::RoleOperationDenied`], or a storage
    /// error.
    pub fn mark_delivered(&mut self, event_id: &str) -> Result<(), PgStoreError> {
        if event_id.is_empty() {
            return Err(PgStoreError::InvalidInput("empty event_id".to_owned()));
        }
        let mut guard = lock_conn(&self.conn)?;
        let mut tx = self.ctx.begin_tx(&mut *guard, TxIsolation::ReadCommitted)?;
        tx.execute(
            QueryTemplate::MarkOutboxEventDelivered,
            &[Some(self.ctx.tenant_id().as_str()), Some(event_id)],
        )?;
        let _ = tx.commit()?;
        Ok(())
    }

    /// Purge outbox events whose expiry timestamp is `<= now_unix_secs` (`munio_worker_retention`).
    ///
    /// # Errors
    ///
    /// Returns [`PgStoreError::RoleOperationDenied`] or a storage error.
    pub fn purge_expired(&mut self, now_unix_secs: i64) -> Result<(), PgStoreError> {
        let mut guard = lock_conn(&self.conn)?;
        let mut tx = self.ctx.begin_tx(&mut *guard, TxIsolation::ReadCommitted)?;
        let now_str = now_unix_secs.to_string();
        tx.execute(
            QueryTemplate::PurgeExpiredOutboxEvents,
            &[Some(self.ctx.tenant_id().as_str()), Some(now_str.as_str())],
        )?;
        let _ = tx.commit()?;
        Ok(())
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
    conn: Mutex<C>,
    ctx: PgStoreContext,
}

impl<C: PgConnection> PgIdempotencyStore<C> {
    /// Construct a new [`PgIdempotencyStore`] bound to `ctx`.
    #[must_use]
    pub const fn new(conn: C, ctx: PgStoreContext) -> Self {
        Self {
            conn: Mutex::new(conn),
            ctx,
        }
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
        let mut guard = lock_conn(&self.conn)?;
        let mut tx = self.ctx.begin_tx(&mut *guard, TxIsolation::Serializable)?;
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
                let _ = tx.commit()?;
                return Ok(false);
            }
            let _ = tx.rollback()?;
            return Err(PgStoreError::ConflictingDuplicate {
                kind: "idempotency",
                key: record.idempotency_key.clone(),
            });
        }

        let exp = record.expires_at_unix_secs.to_string();
        tx.execute(
            QueryTemplate::InsertIdempotencyOutcome,
            &[
                Some(record.tenant_id.as_str()),
                Some(record.idempotency_key.as_str()),
                Some(record.request_digest.as_str()),
                Some(record.response_digest.as_str()),
                Some(exp.as_str()),
            ],
        )?;
        let _ = tx.commit()?;
        Ok(true)
    }

    /// Purge expired idempotency records (`munio_worker_retention`).
    ///
    /// # Errors
    ///
    /// Returns [`PgStoreError::RoleOperationDenied`] or a storage error.
    pub fn purge_expired(&mut self, now_unix_secs: i64) -> Result<(), PgStoreError> {
        let mut guard = lock_conn(&self.conn)?;
        let mut tx = self.ctx.begin_tx(&mut *guard, TxIsolation::ReadCommitted)?;
        let now_str = now_unix_secs.to_string();
        tx.execute(
            QueryTemplate::PurgeExpiredIdempotencyOutcomes,
            &[Some(self.ctx.tenant_id().as_str()), Some(now_str.as_str())],
        )?;
        let _ = tx.commit()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use munio_contracts::digest::Sha256Digest;
    use munio_contracts::ids::PrincipalId;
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
    use crate::wire::{ConnectionHealth, PgRow, PgServerVersion, QueryResult};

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
        health: ConnectionHealth,
        bound_gucs: Vec<String>,
        template_results: Vec<Result<QueryResult, PgStoreError>>,
    }

    impl MiniPgConn {
        fn with_results(template_results: Vec<Result<QueryResult, PgStoreError>>) -> Self {
            Self {
                health: ConnectionHealth::Healthy,
                bound_gucs: Vec::new(),
                template_results,
            }
        }
    }

    impl PgConnection for MiniPgConn {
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
                return Ok(QueryResult {
                    rows: vec![PgRow::new(vec![Some(String::new())])],
                    command_tag: "SELECT 1".to_owned(),
                });
            }
            if sql == "SELECT txid_current()::text" {
                return Ok(QueryResult {
                    rows: vec![PgRow::new(vec![Some("5001".to_owned())])],
                    command_tag: "SELECT 1".to_owned(),
                });
            }
            if sql.contains("current_setting('munio.principal_id'") {
                return Ok(QueryResult {
                    rows: vec![PgRow::new(
                        self.bound_gucs.iter().cloned().map(Some).collect(),
                    )],
                    command_tag: "SELECT 1".to_owned(),
                });
            }
            if sql.starts_with("BEGIN") || sql == "COMMIT" || sql == "ROLLBACK" {
                if sql.starts_with("BEGIN") {
                    self.bound_gucs.clear();
                }
                return Ok(QueryResult::default());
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
            })
        }
    }

    #[test]
    fn store_context_and_error_guards_fail_closed_across_all_stores() -> Result<(), PgStoreError> {
        let (resolved, action) = build_resolved("0193a8b2-7c4d-7e01-8a9b-0123456789aa")?;
        let other_tenant = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789bb")?;
        let good_salt = vec![0x33u8; 16];

        // PgStoreContext validation + accessors.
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

        // map_floor_write_err: 23505 -> TrustFloorRejected, other passthrough.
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

        // PgMonotonicFloorStore: wrong tenant, fenced prepare/commit, replay rejections, bad hex, drain_journal.
        let bad_hex_row = QueryResult {
            rows: vec![PgRow::new(vec![
                Some("1".to_owned()),
                Some("not-sha512-hex".to_owned()),
            ])],
            command_tag: "SELECT 1".to_owned(),
        };
        let floor_store = PgMonotonicFloorStore::new(
            MiniPgConn::with_results(vec![Ok(bad_hex_row)]),
            ctx.clone(),
        );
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

        // Fence the store and verify prepare_advance & commit_anchored_advance both fail closed.
        let mut fenced = PgMonotonicFloorStore::new(MiniPgConn::with_results(vec![]), ctx.clone());
        let anchor_read = RestoreAnchorRead::AssertedFreshVerified {
            tenant_id: other_tenant.clone(),
            anchor_epoch: 2,
            anchor_digest: Sha512Digest::from_bytes([2u8; 64]),
            replay_chain: munio_kernel::trust::AssertedReplayChain::AssertedComplete {
                origin: munio_kernel::trust::AnchoredCheckpoint {
                    epoch: 1,
                    digest: Sha512Digest::from_bytes([2u8; 64]),
                },
            },
        };
        let decision = fenced.admit_restore(
            &other_tenant,
            1,
            &Sha512Digest::from_bytes([2u8; 64]),
            &anchor_read,
        )?;
        assert_ne!(decision, RestoreDecision::Admit);
        assert!(fenced.is_execution_fenced());

        let cp_same = FloorCheckpoint {
            tenant_id: ctx.tenant_id().clone(),
            epoch: 1,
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
            sequence: 1,
            checkpoint_digest: Sha512Digest::from_bytes([3u8; 64]),
        };
        assert!(matches!(
            fenced.commit_anchored_advance(&pending_same, &AnchorAckState::Absent),
            Err(PgStoreError::ExecutionFenced(_))
        ));
        let pending_other = PendingAdvance {
            tenant_id: other_tenant.clone(),
            trust_root_id: 1,
            role_id: 1,
            sequence: 1,
            checkpoint_digest: Sha512Digest::from_bytes([3u8; 64]),
        };
        assert!(matches!(
            fenced.complete_anchored_replay(&pending_other, &AnchorAckState::Absent),
            Err(PgStoreError::TrustFloorRejected(_))
        ));
        assert!(matches!(
            fenced.complete_anchored_replay(&pending_same, &AnchorAckState::Absent),
            Err(PgStoreError::TrustFloorRejected(_))
        ));
        assert!(!fenced.drain_journal()?.is_empty());

        // Unfenced commit_anchored_advance wrong tenant, plus regressing epoch rejections
        // across prepare_advance, commit_anchored_advance, and complete_anchored_replay.
        let existing_epoch_5 = QueryResult {
            rows: vec![PgRow::new(vec![
                Some("5".to_owned()),
                Some(Sha512Digest::from_bytes([9u8; 64]).to_hex()),
            ])],
            command_tag: "SELECT 1".to_owned(),
        };
        let mut unfenced = PgMonotonicFloorStore::new(
            MiniPgConn::with_results(vec![
                Ok(existing_epoch_5.clone()),
                Ok(existing_epoch_5.clone()),
            ]),
            ctx.clone(),
        );
        assert!(matches!(
            unfenced.commit_anchored_advance(&pending_other, &AnchorAckState::Absent),
            Err(PgStoreError::TrustFloorRejected(_))
        ));
        let cp_regressed = FloorCheckpoint {
            tenant_id: ctx.tenant_id().clone(),
            epoch: 3,
            state_digest: Sha512Digest::from_bytes([3u8; 64]),
        };
        assert!(matches!(
            unfenced.prepare_advance(&cp_regressed, 1, 1),
            Err(PgStoreError::TrustFloorRejected(_))
        ));
        let pending_regressed = PendingAdvance {
            tenant_id: ctx.tenant_id().clone(),
            trust_root_id: 1,
            role_id: 1,
            sequence: 3,
            checkpoint_digest: Sha512Digest::from_bytes([3u8; 64]),
        };
        let ack_regressed =
            AnchorAckState::AssertedVerified(munio_kernel::trust::AnchorAckRecord {
                tenant_id: ctx.tenant_id().clone(),
                trust_root_id: 1,
                role_id: 1,
                sequence: 3,
                checkpoint_digest: Sha512Digest::from_bytes([3u8; 64]),
            });
        assert!(matches!(
            unfenced.commit_anchored_advance(&pending_regressed, &ack_regressed),
            Err(PgStoreError::TrustFloorRejected(_))
        ));
        let mut unfenced_replay = PgMonotonicFloorStore::new(
            MiniPgConn::with_results(vec![Ok(existing_epoch_5)]),
            ctx.clone(),
        );
        assert!(matches!(
            unfenced_replay.complete_anchored_replay(&pending_regressed, &ack_regressed),
            Err(PgStoreError::TrustFloorRejected(_))
        ));

        // PgDurableReceiptStore: wrong tenant + invalid persisted receipt_id + drain_journal.
        let bad_receipt_rows = QueryResult {
            rows: vec![PgRow::new(vec![
                Some("".to_owned()),
                Some("1".to_owned()),
                Some(Sha512Digest::from_bytes([4u8; 64]).to_hex()),
            ])],
            command_tag: "SELECT 1".to_owned(),
        };
        let mut receipt_store = PgDurableReceiptStore::new(
            MiniPgConn::with_results(vec![Ok(bad_receipt_rows)]),
            ctx.clone(),
        );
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
            receipt_store.list_receipts(ctx.tenant_id()),
            Err(PgStoreError::WireProtocol(_))
        ));
        assert!(receipt_store.drain_journal()?.is_empty());

        // PgOutboxStore: invalid inputs + bad expires_at + purge_expired.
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
                Some("pending".to_owned()),
                Some("not-an-i64".to_owned()),
            ])],
            command_tag: "SELECT 1".to_owned(),
        };
        let mut outbox =
            PgOutboxStore::new(MiniPgConn::with_results(vec![Ok(bad_exp_row)]), outbox_ctx);
        assert!(matches!(
            outbox.enqueue(&OutboxEventRecord {
                tenant_id: other_tenant.clone(),
                event_id: "ev-1".to_owned(),
                event_kind: "k".to_owned(),
                payload_digest: "d".to_owned(),
                status: "pending".to_owned(),
                expires_at_unix_secs: 100,
            }),
            Err(PgStoreError::InvalidInput(_))
        ));
        assert!(matches!(
            outbox.enqueue(&OutboxEventRecord {
                tenant_id: ctx.tenant_id().clone(),
                event_id: String::new(),
                event_kind: "k".to_owned(),
                payload_digest: "d".to_owned(),
                status: "pending".to_owned(),
                expires_at_unix_secs: 100,
            }),
            Err(PgStoreError::InvalidInput(_))
        ));
        assert!(matches!(
            outbox.claim_pending(0),
            Err(PgStoreError::InvalidInput(_))
        ));
        assert!(matches!(
            outbox.claim_pending(5),
            Err(PgStoreError::WireProtocol(_))
        ));
        assert!(matches!(
            outbox.mark_delivered(""),
            Err(PgStoreError::InvalidInput(_))
        ));

        // PgIdempotencyStore: invalid inputs + purge_expired under retention role.
        let retention_ctx = PgStoreContext::new(
            RuntimeRole::WorkerRetention,
            resolved,
            action,
            None,
            good_salt,
        )?;
        let mut idem = PgIdempotencyStore::new(MiniPgConn::with_results(vec![]), retention_ctx);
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

        // Exercise MiniPgConn trait helpers & poisoned paths so test helpers stay covered.
        let mut conn_check = MiniPgConn::with_results(vec![]);
        assert_eq!(conn_check.backend_pid(), 404);
        assert!(conn_check.server_version().is_some());
        assert!(conn_check.query_simple("SELECT 1").is_ok());
        conn_check.mark_poisoned();
        assert_eq!(
            conn_check.query_simple("SELECT 1"),
            Err(PgStoreError::ConnectionPoisoned)
        );
        assert_eq!(
            conn_check.query_params("SELECT 1", &[]),
            Err(PgStoreError::ConnectionPoisoned)
        );
        Ok(())
    }
}

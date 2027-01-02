//! Type-state multi-tenant PostgreSQL transaction wrapper (`TenantTx`) with closed query
//! templates, per-statement `munio_guc_guard` enforcement, post-binding savepoint stack tracking,
//! pre-commit 8-GUC re-verification, durable audit-sink journaling, and fail-closed poison-on-drop
//! semantics.

use core::fmt::Write as _;

use munio_contracts::ids::TenantId;
use munio_contracts::tenancy::{ContextGucStatement, is_canonical_pg_identifier};
use munio_crypto::digest::try_sha256;
use munio_tenancy::hierarchy::OrgUnitId;
use munio_tenancy::identity::{ActionScope, ResolvedTenantContext};

use crate::error::{PgStoreError, SQLSTATE_GUC_GUARD_MISMATCH, SQLSTATE_SERIALIZATION_FAILURE};
use crate::guc_audit::{GuardAuditSink, GuardJournalEntry, GucRebindAlert};
use crate::roles::{CoreTable, RoleOperation, RuntimeRole, is_role_operation_admitted};
use crate::schema::{SqlToken, VerifiedCatalogConnection, lex_sql_script};
use crate::wire::{ConnectionHealth, PgConnection, PgTransactionStatus, QueryResult};

/// Minimum required guard salt length in bytes (`16` bytes / 128 bits).
pub const MIN_GUARD_SALT_LEN: usize = 16;

/// Maximum permitted guard salt length in bytes (`64` bytes / 512 bits).
pub const MAX_GUARD_SALT_LEN: usize = 64;

/// Maximum nested savepoints tracked within a single [`TenantTx`].
pub const MAX_ACTIVE_SAVEPOINTS: usize = 32;

/// Fixed SQL query issued inside every opened [`TenantTx`] to record the live backend process ID
/// (`pg_backend_pid()`) serving that transaction (accurate even across PgBouncer transaction-mode
/// backend reassignments).
pub const TX_BACKEND_PID_SQL: &str = "SELECT pg_catalog.pg_backend_pid()::bigint";

/// PostgreSQL transaction isolation level for [`TenantTx`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TxIsolation {
    /// `BEGIN ISOLATION LEVEL READ COMMITTED`.
    ReadCommitted,
    /// `BEGIN ISOLATION LEVEL REPEATABLE READ` (snapshot-consistent multi-query reads).
    RepeatableRead,
    /// `BEGIN ISOLATION LEVEL SERIALIZABLE` (required for monotonic trust-floor compare-and-advance).
    Serializable,
}

impl TxIsolation {
    /// Fixed SQL `BEGIN` statement for this isolation level.
    #[must_use]
    pub const fn begin_sql(self) -> &'static str {
        match self {
            Self::ReadCommitted => "BEGIN ISOLATION LEVEL READ COMMITTED",
            Self::RepeatableRead => "BEGIN ISOLATION LEVEL REPEATABLE READ",
            Self::Serializable => "BEGIN ISOLATION LEVEL SERIALIZABLE",
        }
    }
}

/// Closed registry of protected parameterized SQL query templates executed inside [`TenantTx`].
///
/// Every template opens with the materialized
/// `munio.munio_guc_guard($1::text, $2::text, $3::bigint, $4::text, $5::text) AS ok` CTE,
/// forces unconditional guard evaluation even on 0-row or RLS-filtered scans (`FROM g WHERE g.ok`
/// as sole source for `INSERT`, or scalar `InitPlan` `WHERE (SELECT g.ok FROM g)` for
/// `SELECT`/`UPDATE`/`DELETE`), and binds all runtime arguments through PostgreSQL's extended
/// query protocol (`$6`, `$7`, ...). Arbitrary SQL strings are never accepted by [`TenantTx`].
///
/// Trust-floor checkpoint and restore-fence mutations are intentionally crate-private
/// (`InternalQueryTemplate`) so external callers cannot bypass [`crate::floor_store::PgMonotonicFloorStore`]'s
/// anchor-first two-phase commit and persistent restore-fencing invariants.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum QueryTemplate {
    /// Read the highest persisted trust-floor epoch and state digest for the bound tenant.
    SelectLatestTrustFloor,
    /// Read the persisted restore-admission execution fence for the bound tenant.
    SelectRestoreFence,
    /// Read a single durable receipt by `(tenant_id, receipt_id)`.
    SelectReceiptById,
    /// Keyset-paginate durable receipts for the bound tenant in per-tenant `seq` append order.
    ListReceipts,
    /// Append a new durable receipt row with a per-tenant monotonic `seq` allocated from
    /// `munio.receipt_sequences` and return the assigned `seq::text`.
    InsertReceipt,
    /// Enqueue a new transactional outbox event for the bound tenant.
    InsertOutboxEvent,
    /// Atomically lease pending or expired-claim outbox events in deterministic lexical
    /// `event_id ASC` order using `FOR UPDATE OF o SKIP LOCKED`.
    ClaimPendingOutboxEvents,
    /// Mark a leased outbox event as delivered only if owned by the calling worker.
    MarkOutboxEventDelivered,
    /// Purge expired outbox events (`munio_worker_retention` only, best-effort TTL retention
    /// sweep over `expires_at_unix_secs <= $7`).
    PurgeExpiredOutboxEvents,
    /// Lookup an idempotency outcome by `(tenant_id, idempotency_key)`.
    SelectIdempotencyOutcome,
    /// Insert a new idempotency outcome row.
    InsertIdempotencyOutcome,
    /// Purge expired idempotency outcomes (`munio_worker_retention` only).
    PurgeExpiredIdempotencyOutcomes,
    /// Read the bound tenant row from `munio.tenants`.
    SelectTenantById,
    /// Compare-and-swap update of lifecycle state on `munio.tenants` (`revision = $8`, incrementing
    /// `revision = revision + 1` and returning the new `revision::text`).
    UpdateTenantLifecycle,
}

impl QueryTemplate {
    /// All closed public query templates for static admission verification.
    pub const ALL: &'static [Self] = &[
        Self::SelectLatestTrustFloor,
        Self::SelectRestoreFence,
        Self::SelectReceiptById,
        Self::ListReceipts,
        Self::InsertReceipt,
        Self::InsertOutboxEvent,
        Self::ClaimPendingOutboxEvents,
        Self::MarkOutboxEventDelivered,
        Self::PurgeExpiredOutboxEvents,
        Self::SelectIdempotencyOutcome,
        Self::InsertIdempotencyOutcome,
        Self::PurgeExpiredIdempotencyOutcomes,
        Self::SelectTenantById,
        Self::UpdateTenantLifecycle,
    ];

    /// Stable machine identifier for diagnostics and argument-digest domain binding.
    #[must_use]
    pub const fn id(self) -> &'static str {
        match self {
            Self::SelectLatestTrustFloor => "select_latest_trust_floor",
            Self::SelectRestoreFence => "select_restore_fence",
            Self::SelectReceiptById => "select_receipt_by_id",
            Self::ListReceipts => "list_receipts",
            Self::InsertReceipt => "insert_receipt",
            Self::InsertOutboxEvent => "insert_outbox_event",
            Self::ClaimPendingOutboxEvents => "claim_pending_outbox_events",
            Self::MarkOutboxEventDelivered => "mark_outbox_event_delivered",
            Self::PurgeExpiredOutboxEvents => "purge_expired_outbox_events",
            Self::SelectIdempotencyOutcome => "select_idempotency_outcome",
            Self::InsertIdempotencyOutcome => "insert_idempotency_outcome",
            Self::PurgeExpiredIdempotencyOutcomes => "purge_expired_idempotency_outcomes",
            Self::SelectTenantById => "select_tenant_by_id",
            Self::UpdateTenantLifecycle => "update_tenant_lifecycle",
        }
    }

    /// Primary core table accessed by this template.
    #[must_use]
    pub const fn table(self) -> CoreTable {
        match self {
            Self::SelectLatestTrustFloor => CoreTable::TrustFloorVersions,
            Self::SelectRestoreFence => CoreTable::TrustFloorRestoreFences,
            Self::SelectReceiptById | Self::ListReceipts | Self::InsertReceipt => {
                CoreTable::DurableReceipts
            }
            Self::InsertOutboxEvent
            | Self::ClaimPendingOutboxEvents
            | Self::MarkOutboxEventDelivered
            | Self::PurgeExpiredOutboxEvents => CoreTable::OutboxEvents,
            Self::SelectIdempotencyOutcome
            | Self::InsertIdempotencyOutcome
            | Self::PurgeExpiredIdempotencyOutcomes => CoreTable::IdempotencyOutcomes,
            Self::SelectTenantById | Self::UpdateTenantLifecycle => CoreTable::Tenants,
        }
    }

    /// Primary SQL table privilege operation for this template.
    #[must_use]
    pub const fn operation(self) -> RoleOperation {
        match self {
            Self::SelectLatestTrustFloor
            | Self::SelectRestoreFence
            | Self::SelectReceiptById
            | Self::ListReceipts
            | Self::SelectIdempotencyOutcome
            | Self::SelectTenantById => RoleOperation::Select,
            Self::InsertReceipt | Self::InsertOutboxEvent | Self::InsertIdempotencyOutcome => {
                RoleOperation::Insert
            }
            Self::ClaimPendingOutboxEvents
            | Self::MarkOutboxEventDelivered
            | Self::UpdateTenantLifecycle => RoleOperation::Update,
            Self::PurgeExpiredOutboxEvents | Self::PurgeExpiredIdempotencyOutcomes => {
                RoleOperation::Delete
            }
        }
    }

    /// Complete set of SQL privilege operations on [`Self::table`] required to execute this
    /// template.
    #[must_use]
    pub const fn required_operations(self) -> &'static [RoleOperation] {
        match self {
            Self::SelectLatestTrustFloor
            | Self::SelectRestoreFence
            | Self::SelectReceiptById
            | Self::ListReceipts
            | Self::SelectIdempotencyOutcome
            | Self::SelectTenantById => &[RoleOperation::Select],
            Self::InsertReceipt | Self::InsertOutboxEvent | Self::InsertIdempotencyOutcome => {
                &[RoleOperation::Insert]
            }
            Self::ClaimPendingOutboxEvents
            | Self::MarkOutboxEventDelivered
            | Self::UpdateTenantLifecycle => &[RoleOperation::Select, RoleOperation::Update],
            Self::PurgeExpiredOutboxEvents | Self::PurgeExpiredIdempotencyOutcomes => {
                &[RoleOperation::Select, RoleOperation::Delete]
            }
        }
    }

    /// Complete set of `(table, operation)` privilege pairs across all tables touched by this
    /// template (including auxiliary sequence-allocator CTE tables).
    #[must_use]
    pub const fn required_table_operations(self) -> &'static [(CoreTable, RoleOperation)] {
        match self {
            Self::SelectLatestTrustFloor => {
                &[(CoreTable::TrustFloorVersions, RoleOperation::Select)]
            }
            Self::SelectRestoreFence => {
                &[(CoreTable::TrustFloorRestoreFences, RoleOperation::Select)]
            }
            Self::SelectReceiptById | Self::ListReceipts => {
                &[(CoreTable::DurableReceipts, RoleOperation::Select)]
            }
            Self::InsertReceipt => &[
                (CoreTable::ReceiptSequences, RoleOperation::Select),
                (CoreTable::ReceiptSequences, RoleOperation::Insert),
                (CoreTable::ReceiptSequences, RoleOperation::Update),
                (CoreTable::DurableReceipts, RoleOperation::Insert),
            ],
            Self::InsertOutboxEvent => &[(CoreTable::OutboxEvents, RoleOperation::Insert)],
            Self::ClaimPendingOutboxEvents | Self::MarkOutboxEventDelivered => &[
                (CoreTable::OutboxEvents, RoleOperation::Select),
                (CoreTable::OutboxEvents, RoleOperation::Update),
            ],
            Self::PurgeExpiredOutboxEvents => &[
                (CoreTable::OutboxEvents, RoleOperation::Select),
                (CoreTable::OutboxEvents, RoleOperation::Delete),
            ],
            Self::SelectIdempotencyOutcome => {
                &[(CoreTable::IdempotencyOutcomes, RoleOperation::Select)]
            }
            Self::InsertIdempotencyOutcome => {
                &[(CoreTable::IdempotencyOutcomes, RoleOperation::Insert)]
            }
            Self::PurgeExpiredIdempotencyOutcomes => &[
                (CoreTable::IdempotencyOutcomes, RoleOperation::Select),
                (CoreTable::IdempotencyOutcomes, RoleOperation::Delete),
            ],
            Self::SelectTenantById => &[(CoreTable::Tenants, RoleOperation::Select)],
            Self::UpdateTenantLifecycle => &[
                (CoreTable::Tenants, RoleOperation::Select),
                (CoreTable::Tenants, RoleOperation::Update),
            ],
        }
    }

    /// Exact number of domain arguments expected after the five guard parameters (`$1..=$5`).
    #[must_use]
    pub const fn expected_arg_count(self) -> usize {
        match self {
            Self::SelectLatestTrustFloor | Self::SelectRestoreFence | Self::SelectTenantById => 1,
            Self::SelectReceiptById
            | Self::PurgeExpiredOutboxEvents
            | Self::SelectIdempotencyOutcome
            | Self::PurgeExpiredIdempotencyOutcomes => 2,
            Self::ListReceipts | Self::MarkOutboxEventDelivered | Self::UpdateTenantLifecycle => 3,
            Self::InsertReceipt => 4,
            Self::InsertOutboxEvent
            | Self::ClaimPendingOutboxEvents
            | Self::InsertIdempotencyOutcome => 5,
        }
    }

    /// Fixed compile-time parameterized SQL statement prefixed with the materialized
    /// `munio.munio_guc_guard($1::text, $2::text, $3::bigint, $4::text, $5::text) AS ok` CTE and
    /// gating unconditionally on `g` even when the target table returns 0 rows or RLS filters out
    /// all rows. Every template takes the owning `tenant_id` as `$6::uuid` (`args[0]`), which
    /// [`TenantTx::execute`] validates against [`TenantTx::tenant_id`] before dispatching.
    #[must_use]
    pub const fn sql(self) -> &'static str {
        match self {
            Self::SelectLatestTrustFloor => {
                "WITH g AS MATERIALIZED (SELECT munio.munio_guc_guard($1::text, $2::text, $3::bigint, $4::text, $5::text) AS ok) \
                 SELECT epoch::text, state_digest FROM \"munio\".\"trust_floor_versions\" \
                 WHERE (SELECT g.ok FROM g) AND tenant_id = $6::uuid ORDER BY epoch DESC LIMIT 1"
            }
            Self::SelectRestoreFence => {
                "WITH g AS MATERIALIZED (SELECT munio.munio_guc_guard($1::text, $2::text, $3::bigint, $4::text, $5::text) AS ok) \
                 SELECT fenced::text, required_epoch::text, reason, updated_at_epoch::text \
                 FROM \"munio\".\"trust_floor_restore_fences\" \
                 WHERE (SELECT g.ok FROM g) AND tenant_id = $6::uuid"
            }
            Self::SelectReceiptById => {
                "WITH g AS MATERIALIZED (SELECT munio.munio_guc_guard($1::text, $2::text, $3::bigint, $4::text, $5::text) AS ok) \
                 SELECT receipt_id, floor_epoch::text, payload_digest \
                 FROM \"munio\".\"durable_receipts\" \
                 WHERE (SELECT g.ok FROM g) AND tenant_id = $6::uuid AND receipt_id = $7"
            }
            Self::ListReceipts => {
                "WITH g AS MATERIALIZED (SELECT munio.munio_guc_guard($1::text, $2::text, $3::bigint, $4::text, $5::text) AS ok) \
                 SELECT seq::text, receipt_id, floor_epoch::text, payload_digest \
                 FROM \"munio\".\"durable_receipts\" \
                 WHERE (SELECT g.ok FROM g) AND tenant_id = $6::uuid AND seq > $7::bigint \
                 ORDER BY seq ASC LIMIT $8::bigint"
            }
            Self::InsertReceipt => {
                "WITH g AS MATERIALIZED (SELECT munio.munio_guc_guard($1::text, $2::text, $3::bigint, $4::text, $5::text) AS ok), \
                 alloc AS (\
                   INSERT INTO \"munio\".\"receipt_sequences\" (tenant_id, next_seq) \
                   SELECT $6::uuid, 1::bigint FROM g WHERE g.ok \
                   ON CONFLICT (tenant_id) DO UPDATE \
                   SET next_seq = \"munio\".\"receipt_sequences\".next_seq + 1 \
                   RETURNING tenant_id, next_seq AS seq\
                 ) \
                 INSERT INTO \"munio\".\"durable_receipts\" \
                 (tenant_id, seq, receipt_id, floor_epoch, payload_digest) \
                 SELECT a.tenant_id, a.seq, $7, $8::bigint, $9 FROM alloc a \
                 WHERE (SELECT g.ok FROM g) \
                 RETURNING seq::text"
            }
            Self::InsertOutboxEvent => {
                "WITH g AS MATERIALIZED (SELECT munio.munio_guc_guard($1::text, $2::text, $3::bigint, $4::text, $5::text) AS ok) \
                 INSERT INTO \"munio\".\"outbox_events\" \
                 (tenant_id, event_id, event_kind, payload_digest, status, claimed_by, lease_expires_at_unix_secs, expires_at_unix_secs) \
                 SELECT $6::uuid, $7, $8, $9, 'pending', NULL, NULL, $10::bigint FROM g WHERE g.ok"
            }
            Self::ClaimPendingOutboxEvents => {
                "WITH g AS MATERIALIZED (SELECT munio.munio_guc_guard($1::text, $2::text, $3::bigint, $4::text, $5::text) AS ok), \
                 candidate AS (\
                   SELECT o.event_id FROM \"munio\".\"outbox_events\" o \
                   WHERE (SELECT g.ok FROM g) AND o.tenant_id = $6::uuid \
                     AND (o.status = 'pending' OR (o.status = 'claimed' AND COALESCE(o.lease_expires_at_unix_secs, 0) <= $8::bigint)) \
                   ORDER BY o.event_id COLLATE \"C\" ASC LIMIT $10::bigint \
                   FOR UPDATE OF o SKIP LOCKED\
                 ) \
                 UPDATE \"munio\".\"outbox_events\" o \
                 SET status = 'claimed', claimed_by = $7, lease_expires_at_unix_secs = $9::bigint \
                 FROM candidate c \
                 WHERE (SELECT g.ok FROM g) AND o.tenant_id = $6::uuid AND o.event_id = c.event_id \
                 RETURNING o.event_id, o.event_kind, o.payload_digest, o.status, \
                 o.expires_at_unix_secs::text, o.claimed_by, o.lease_expires_at_unix_secs::text"
            }
            Self::MarkOutboxEventDelivered => {
                "WITH g AS MATERIALIZED (SELECT munio.munio_guc_guard($1::text, $2::text, $3::bigint, $4::text, $5::text) AS ok) \
                 UPDATE \"munio\".\"outbox_events\" \
                 SET status = 'delivered', lease_expires_at_unix_secs = NULL \
                 WHERE (SELECT g.ok FROM g) AND tenant_id = $6::uuid AND event_id = $7 \
                   AND status = 'claimed' AND claimed_by = $8 \
                 RETURNING event_id"
            }
            Self::PurgeExpiredOutboxEvents => {
                "WITH g AS MATERIALIZED (SELECT munio.munio_guc_guard($1::text, $2::text, $3::bigint, $4::text, $5::text) AS ok) \
                 DELETE FROM \"munio\".\"outbox_events\" \
                 WHERE (SELECT g.ok FROM g) AND tenant_id = $6::uuid AND expires_at_unix_secs <= $7::bigint"
            }
            Self::SelectIdempotencyOutcome => {
                "WITH g AS MATERIALIZED (SELECT munio.munio_guc_guard($1::text, $2::text, $3::bigint, $4::text, $5::text) AS ok) \
                 SELECT idempotency_key, request_digest, response_digest, expires_at_unix_secs::text \
                 FROM \"munio\".\"idempotency_outcomes\" \
                 WHERE (SELECT g.ok FROM g) AND tenant_id = $6::uuid AND idempotency_key = $7"
            }
            Self::InsertIdempotencyOutcome => {
                "WITH g AS MATERIALIZED (SELECT munio.munio_guc_guard($1::text, $2::text, $3::bigint, $4::text, $5::text) AS ok) \
                 INSERT INTO \"munio\".\"idempotency_outcomes\" \
                 (tenant_id, idempotency_key, request_digest, response_digest, expires_at_unix_secs) \
                 SELECT $6::uuid, $7, $8, $9, $10::bigint FROM g WHERE g.ok"
            }
            Self::PurgeExpiredIdempotencyOutcomes => {
                "WITH g AS MATERIALIZED (SELECT munio.munio_guc_guard($1::text, $2::text, $3::bigint, $4::text, $5::text) AS ok) \
                 DELETE FROM \"munio\".\"idempotency_outcomes\" \
                 WHERE (SELECT g.ok FROM g) AND tenant_id = $6::uuid AND expires_at_unix_secs <= $7::bigint"
            }
            Self::SelectTenantById => {
                "WITH g AS MATERIALIZED (SELECT munio.munio_guc_guard($1::text, $2::text, $3::bigint, $4::text, $5::text) AS ok) \
                 SELECT tenant_id::text, slug, lifecycle_state, msp_parent_id::text, revision::text \
                 FROM \"munio\".\"tenants\" WHERE (SELECT g.ok FROM g) AND tenant_id = $6::uuid"
            }
            Self::UpdateTenantLifecycle => {
                "WITH g AS MATERIALIZED (SELECT munio.munio_guc_guard($1::text, $2::text, $3::bigint, $4::text, $5::text) AS ok) \
                 UPDATE \"munio\".\"tenants\" SET lifecycle_state = $7, revision = revision + 1 \
                 WHERE (SELECT g.ok FROM g) AND tenant_id = $6::uuid AND revision = $8::bigint \
                 RETURNING revision::text"
            }
        }
    }
}

/// Crate-private query templates restricted to [`crate::floor_store::PgMonotonicFloorStore`]
/// inside `TxIsolation::Serializable` transactions so external callers cannot bypass anchor-first
/// two-phase commits or persistent restore fencing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum InternalQueryTemplate {
    /// Atomically advance `munio.trust_floor_heads.latest_epoch` strictly monotonically and
    /// insert the corresponding row into `munio.trust_floor_versions`, returning `epoch::text`
    /// only when the per-tenant head actually advanced.
    InsertTrustFloor,
    /// Upsert the persisted restore-admission execution fence for the bound tenant.
    UpsertRestoreFence,
}

impl InternalQueryTemplate {
    /// All crate-private templates admitted by static schema admission.
    pub(crate) const ALL: &'static [Self] = &[Self::InsertTrustFloor, Self::UpsertRestoreFence];

    #[must_use]
    pub(crate) const fn id(self) -> &'static str {
        match self {
            Self::InsertTrustFloor => "insert_trust_floor",
            Self::UpsertRestoreFence => "upsert_restore_fence",
        }
    }

    #[must_use]
    pub(crate) const fn required_table_operations(self) -> &'static [(CoreTable, RoleOperation)] {
        match self {
            Self::InsertTrustFloor => &[
                (CoreTable::TrustFloorHeads, RoleOperation::Select),
                (CoreTable::TrustFloorHeads, RoleOperation::Insert),
                (CoreTable::TrustFloorHeads, RoleOperation::Update),
                (CoreTable::TrustFloorVersions, RoleOperation::Insert),
            ],
            Self::UpsertRestoreFence => &[
                (CoreTable::TrustFloorRestoreFences, RoleOperation::Select),
                (CoreTable::TrustFloorRestoreFences, RoleOperation::Insert),
                (CoreTable::TrustFloorRestoreFences, RoleOperation::Update),
            ],
        }
    }

    #[must_use]
    pub(crate) const fn expected_arg_count(self) -> usize {
        match self {
            Self::InsertTrustFloor => 3,
            Self::UpsertRestoreFence => 5,
        }
    }

    #[must_use]
    pub(crate) const fn sql(self) -> &'static str {
        match self {
            Self::InsertTrustFloor => {
                "WITH g AS MATERIALIZED (SELECT munio.munio_guc_guard($1::text, $2::text, $3::bigint, $4::text, $5::text) AS ok), \
                 head AS (\
                   INSERT INTO \"munio\".\"trust_floor_heads\" (tenant_id, latest_epoch) \
                   SELECT $6::uuid, $7::bigint FROM g WHERE g.ok \
                   ON CONFLICT (tenant_id) DO UPDATE \
                   SET latest_epoch = EXCLUDED.latest_epoch \
                   WHERE \"munio\".\"trust_floor_heads\".latest_epoch < EXCLUDED.latest_epoch \
                   RETURNING tenant_id, latest_epoch\
                 ) \
                 INSERT INTO \"munio\".\"trust_floor_versions\" (tenant_id, epoch, state_digest) \
                 SELECT h.tenant_id, h.latest_epoch, $8 FROM head h \
                 WHERE (SELECT g.ok FROM g) \
                 RETURNING epoch::text"
            }
            Self::UpsertRestoreFence => {
                "WITH g AS MATERIALIZED (SELECT munio.munio_guc_guard($1::text, $2::text, $3::bigint, $4::text, $5::text) AS ok) \
                 INSERT INTO \"munio\".\"trust_floor_restore_fences\" \
                 (tenant_id, fenced, required_epoch, reason, updated_at_epoch) \
                 SELECT $6::uuid, $7::boolean, $8::bigint, $9, $10::bigint FROM g WHERE g.ok \
                 ON CONFLICT (tenant_id) DO UPDATE SET \
                 fenced = EXCLUDED.fenced, \
                 required_epoch = EXCLUDED.required_epoch, \
                 reason = EXCLUDED.reason, \
                 updated_at_epoch = EXCLUDED.updated_at_epoch"
            }
        }
    }
}

/// Reject SQL containing forbidden cross-transaction session-state carriers (`SET SESSION`,
/// `LISTEN`, `WITH HOLD`, `CREATE TEMP` / `CREATE TEMPORARY`, or session-scoped advisory locks).
///
/// Uses the PostgreSQL SQL lexer (`lex_sql_script`) so comments, quoted identifiers,
/// `U&"..."` Unicode-escaped identifiers, and spaced schema qualifiers (`pg_catalog . ...`)
/// cannot evade detection, while benign string literals do not cause false positives. Fails
/// closed on unlexable SQL.
///
/// # Errors
///
/// Returns [`PgStoreError::ForbiddenSessionCarrier`] if any forbidden carrier is detected or if
/// `sql` cannot be lexed cleanly.
pub fn reject_forbidden_session_carrier(sql: &str) -> Result<(), PgStoreError> {
    let statements =
        lex_sql_script(sql).map_err(|_| PgStoreError::ForbiddenSessionCarrier("unlexable SQL"))?;

    for stmt in &statements {
        for (idx, tok) in stmt.iter().enumerate() {
            let ident = match tok {
                SqlToken::Word(w) | SqlToken::QuotedIdent(w) => w.to_ascii_lowercase(),
                SqlToken::StringLit(_) | SqlToken::DollarString(_) | SqlToken::Punct(_) => {
                    continue;
                }
            };
            let next_ident = stmt.get(idx + 1).and_then(|t| match t {
                SqlToken::Word(w) | SqlToken::QuotedIdent(w) => Some(w.to_ascii_lowercase()),
                SqlToken::StringLit(_) | SqlToken::DollarString(_) | SqlToken::Punct(_) => None,
            });
            if ident == "listen" {
                return Err(PgStoreError::ForbiddenSessionCarrier("LISTEN"));
            }
            if ident == "set" && next_ident.as_deref() == Some("session") {
                return Err(PgStoreError::ForbiddenSessionCarrier("SET SESSION"));
            }
            if ident == "with" && next_ident.as_deref() == Some("hold") {
                return Err(PgStoreError::ForbiddenSessionCarrier("WITH HOLD"));
            }
            if ident == "create" && matches!(next_ident.as_deref(), Some("temp" | "temporary")) {
                return Err(PgStoreError::ForbiddenSessionCarrier("TEMP TABLE"));
            }
            if matches!(
                ident.as_str(),
                "pg_advisory_lock"
                    | "pg_advisory_lock_shared"
                    | "pg_try_advisory_lock"
                    | "pg_try_advisory_lock_shared"
                    | "pg_advisory_unlock"
                    | "pg_advisory_unlock_shared"
                    | "pg_advisory_unlock_all"
            ) {
                return Err(PgStoreError::ForbiddenSessionCarrier(
                    "session advisory lock",
                ));
            }
        }
    }
    Ok(())
}

/// Encode bytes to lowercase ASCII hex.
#[must_use]
pub fn encode_hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[usize::from(b >> 4)] as char);
        out.push(HEX[usize::from(b & 0x0f)] as char);
    }
    out
}

/// Compute the domain-separated length-framed salted SHA-256 hex digest matching
/// `munio.munio_guc_guard`:
/// `sha256("munio-guc-guard-v1:" || len(salt) || ":" || salt || ";" || len(v0) || ":" || v0 || ";" || ...)`.
///
/// # Errors
///
/// Returns [`PgStoreError::IncompleteContextBindings`] if `bindings` does not match
/// [`ContextGucStatement::ALL`], or [`PgStoreError::Digest`] on FIPS length overflow.
pub fn compute_salted_context_digest(
    guard_salt_hex: &str,
    bindings: &[(ContextGucStatement, String)],
) -> Result<String, PgStoreError> {
    if bindings.len() != ContextGucStatement::ALL.len() {
        return Err(PgStoreError::IncompleteContextBindings);
    }
    let mut payload = format!(
        "munio-guc-guard-v1:{}:{guard_salt_hex};",
        guard_salt_hex.len()
    );
    for (idx, expected_stmt) in ContextGucStatement::ALL.iter().enumerate() {
        let (stmt, val) = &bindings[idx];
        if stmt != expected_stmt {
            return Err(PgStoreError::IncompleteContextBindings);
        }
        let _ = write!(&mut payload, "{}:{val};", val.len());
    }
    let digest = try_sha256(payload.as_bytes())?;
    Ok(digest.to_hex())
}

/// Compute a canonical length-framed salted SHA-256 hex digest over `(template_id, args)` for
/// per-statement guard logging and journal reconciliation.
///
/// # Errors
///
/// Returns [`PgStoreError::Digest`] on FIPS length overflow.
pub fn compute_salted_arg_digest(
    guard_salt_hex: &str,
    template_id: &str,
    args: &[Option<&str>],
) -> Result<String, PgStoreError> {
    let mut buf = Vec::new();
    buf.extend_from_slice(b"munio-guc-guard-arg\0");
    buf.extend_from_slice(guard_salt_hex.as_bytes());
    buf.push(0);
    buf.extend_from_slice(template_id.as_bytes());
    buf.push(0);
    for arg in args {
        match arg {
            None => buf.push(0),
            Some(v) => {
                buf.push(1);
                let len = u64::try_from(v.len()).unwrap_or(u64::MAX);
                buf.extend_from_slice(&len.to_be_bytes());
                buf.extend_from_slice(v.as_bytes());
            }
        }
    }
    let digest = try_sha256(&buf)?;
    Ok(digest.to_hex())
}

/// Compute the post-rollback stack length if `target` is present in the active post-binding
/// savepoint stack; returns `None` when `target` is absent (pre-binding or unknown savepoint).
#[must_use]
pub(crate) fn post_binding_rollback_new_len<T, U>(active: &[T], target: &U) -> Option<usize>
where
    T: PartialEq<U>,
    U: ?Sized,
{
    active
        .iter()
        .rposition(|existing| existing == target)
        .map(|pos| pos + 1)
}

/// Bounded post-binding savepoint stack tracker.
///
/// Only savepoints created strictly AFTER all 8 context GUCs are bound may ever be rolled back
/// to or released; rolling back to any name absent from this stack is rejected as a potential
/// pre-binding savepoint rollback that would erase transaction-local `set_config(..., true)` GUCs.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct SavepointStack {
    active: Vec<String>,
}

impl SavepointStack {
    /// Push a validated post-binding savepoint name onto the active stack.
    ///
    /// # Errors
    ///
    /// Returns [`PgStoreError::InvalidSavepoint`] if `name` is not a canonical PostgreSQL
    /// identifier, duplicates an active savepoint, or exceeds [`MAX_ACTIVE_SAVEPOINTS`].
    pub fn push(&mut self, name: &str) -> Result<(), PgStoreError> {
        if !is_canonical_pg_identifier(name) {
            return Err(PgStoreError::InvalidSavepoint(name.to_owned()));
        }
        if self.active.len() >= MAX_ACTIVE_SAVEPOINTS {
            return Err(PgStoreError::InvalidSavepoint(format!(
                "savepoint stack depth limit ({MAX_ACTIVE_SAVEPOINTS}) exceeded"
            )));
        }
        if self.active.iter().any(|existing| existing == name) {
            return Err(PgStoreError::InvalidSavepoint(format!(
                "duplicate active savepoint `{name}`"
            )));
        }
        self.active.push(name.to_owned());
        Ok(())
    }

    /// Roll back the tracked stack to `name` (keeping `name` active per PostgreSQL `ROLLBACK TO
    /// SAVEPOINT` semantics). Fails closed with [`PgStoreError::PreBindingSavepointRollback`] if
    /// `name` was never created after context binding.
    ///
    /// # Errors
    ///
    /// Returns [`PgStoreError::PreBindingSavepointRollback`] when `name` is not in the active
    /// post-binding stack.
    pub fn rollback_to(&mut self, name: &str) -> Result<(), PgStoreError> {
        let Some(new_len) = post_binding_rollback_new_len(&self.active, name) else {
            return Err(PgStoreError::PreBindingSavepointRollback);
        };
        self.active.truncate(new_len);
        Ok(())
    }

    /// Release `name` and all nested savepoints created after it.
    ///
    /// # Errors
    ///
    /// Returns [`PgStoreError::InvalidSavepoint`] if `name` is not currently active.
    pub fn release(&mut self, name: &str) -> Result<(), PgStoreError> {
        let Some(pos) = self.active.iter().rposition(|existing| existing == name) else {
            return Err(PgStoreError::InvalidSavepoint(format!(
                "unknown savepoint `{name}`"
            )));
        };
        self.active.truncate(pos);
        Ok(())
    }

    /// Return the currently active post-binding savepoint names.
    #[must_use]
    pub fn active(&self) -> &[String] {
        &self.active
    }
}

/// Build the single SQL query that reads all 8 bound context GUCs in canonical
/// [`ContextGucStatement::ALL`] order (used both for pre-`BEGIN` baseline checks and pre-`COMMIT`
/// re-verification).
#[must_use]
pub fn pre_commit_guc_reread_sql() -> String {
    let cols: Vec<String> = ContextGucStatement::ALL
        .iter()
        .map(|stmt| format!("COALESCE(current_setting('{}', true), '')", stmt.guc_name()))
        .collect();
    format!("SELECT {}", cols.join(", "))
}

/// Type-state PostgreSQL transaction bound to a verified [`VerifiedCatalogConnection`] and
/// [`ResolvedTenantContext`].
///
/// Guarantees:
/// 1. Only a role- and catalog-verified [`VerifiedCatalogConnection`] in
///    [`PgTransactionStatus::Idle`] state can open a [`TenantTx`].
/// 2. Session baseline across ALL 8 canonical `munio.*` GUCs is verified empty (`NULL` or `''`)
///    before `BEGIN`.
/// 3. All 8 canonical GUCs from [`ContextGucStatement::ALL`] are bound via fixed transaction-local
///    `set_config(..., $1, true)` statements after enforcing `ResolvedTenantContext` scope.
/// 4. Only closed [`QueryTemplate`] statements permitted for `conn.role()` may execute, each
///    guarded in-band by `munio.munio_guc_guard` and recorded immediately in both the local
///    journal and optional [`GuardAuditSink`] (preserving audit entries across `MU001`, `40001`,
///    rollback, and `Drop`).
/// 5. Only post-binding savepoints may be rolled back to.
/// 6. [`Self::commit`] re-reads all 8 bound GUCs before issuing `COMMIT`, rolling back and
///    poisoning the connection on any divergence.
/// 7. Dropping an uncommitted/unrolled-back [`TenantTx`] rolls back best-effort (if healthy) and
///    permanently poisons the underlying connection so cancelled or abandoned transactions never
///    leak state.
pub struct TenantTx<'conn, C: PgConnection> {
    conn: &'conn mut VerifiedCatalogConnection<C>,
    role: RuntimeRole,
    isolation: TxIsolation,
    tenant_id: TenantId,
    tx_backend_pid: u32,
    bindings: Vec<(ContextGucStatement, String)>,
    guard_salt_hex: String,
    context_digest_hex: String,
    virtual_xid: String,
    sequence: u64,
    savepoints: SavepointStack,
    journal: Vec<GuardJournalEntry>,
    audit_sink: Option<&'conn GuardAuditSink>,
    finished: bool,
}

impl<'conn, C: PgConnection> TenantTx<'conn, C> {
    /// Open a tenant-scoped PostgreSQL transaction bound to `context` for `(action, target_org_unit)`
    /// on a catalog-verified `conn` under `isolation`.
    ///
    /// # Errors
    ///
    /// Returns:
    /// - [`PgStoreError::ConnectionPoisoned`] if `conn` is already poisoned.
    /// - [`PgStoreError::RoleOperationDenied`] if `conn.role()` is not a tenant runtime role.
    /// - [`PgStoreError::InvalidGuardSalt`] if `guard_salt` is outside `16..=64` bytes or all zero.
    /// - [`PgStoreError::TenancyScope`] if `context` does not authorize `(action, target_org_unit)`.
    /// - [`PgStoreError::NonEmptySessionBaseline`] if ANY of the 8 canonical `munio.*` GUCs is
    ///   non-empty immediately after `BEGIN` before context GUC binding (rolls back and poisons
    ///   `conn`; running inside the pinned transaction ensures PgBouncer transaction-mode poolers
    ///   cannot reassign the server backend between the baseline check and `BEGIN`).
    /// - [`PgStoreError::ServerError`] / [`PgStoreError::TransportIo`] / [`PgStoreError::WireProtocol`]
    ///   if `conn` is not idle or transaction startup / GUC binding fails (poisons `conn`).
    pub fn begin(
        conn: &'conn mut VerifiedCatalogConnection<C>,
        context: &ResolvedTenantContext,
        action: &ActionScope,
        target_org_unit: Option<&OrgUnitId>,
        guard_salt: &[u8],
        isolation: TxIsolation,
    ) -> Result<Self, PgStoreError> {
        Self::begin_with_audit_sink(
            conn,
            context,
            action,
            target_org_unit,
            guard_salt,
            isolation,
            None,
        )
    }

    /// Open a tenant-scoped PostgreSQL transaction attached to a durable [`GuardAuditSink`] so
    /// every guarded statement is retained even across `MU001`, `40001`, rollback, or `Drop`.
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`Self::begin`].
    pub fn begin_with_audit_sink(
        conn: &'conn mut VerifiedCatalogConnection<C>,
        context: &ResolvedTenantContext,
        action: &ActionScope,
        target_org_unit: Option<&OrgUnitId>,
        guard_salt: &[u8],
        isolation: TxIsolation,
        audit_sink: Option<&'conn GuardAuditSink>,
    ) -> Result<Self, PgStoreError> {
        if conn.health() == ConnectionHealth::Poisoned {
            return Err(PgStoreError::ConnectionPoisoned);
        }
        let role = conn.role();
        if !role.is_tenant_runtime_role() {
            return Err(PgStoreError::RoleOperationDenied {
                role,
                operation: "tenant_tx_begin",
            });
        }
        if !(MIN_GUARD_SALT_LEN..=MAX_GUARD_SALT_LEN).contains(&guard_salt.len())
            || guard_salt.iter().all(|&b| b == 0)
        {
            return Err(PgStoreError::InvalidGuardSalt);
        }

        let bindings = context.context_guc_bindings(action, target_org_unit)?;
        if bindings.len() != ContextGucStatement::ALL.len() {
            return Err(PgStoreError::IncompleteContextBindings);
        }
        for (idx, expected) in ContextGucStatement::ALL.iter().enumerate() {
            if &bindings[idx].0 != expected {
                return Err(PgStoreError::IncompleteContextBindings);
            }
        }
        let tenant_id = TenantId::parse(&bindings[0].1)?;
        let guard_salt_hex = encode_hex_lower(guard_salt);
        let context_digest_hex = compute_salted_context_digest(&guard_salt_hex, &bindings)?;

        let raw = conn.conn_mut();
        if raw.transaction_status() != PgTransactionStatus::Idle {
            raw.mark_poisoned();
            return Err(PgStoreError::WireProtocol(
                "TenantTx::begin requires an idle connection outside any transaction block"
                    .to_owned(),
            ));
        }

        if let Err(err) = raw.query_simple(isolation.begin_sql()) {
            raw.mark_poisoned();
            return Err(err);
        }

        // Baseline check INSIDE the pinned transaction immediately after `BEGIN` (before binding
        // any `munio.*` GUCs): ALL 8 canonical `munio.*` GUCs must be empty (`''`) because
        // `COALESCE(current_setting(..., true), '')` always yields non-NULL text. Running after
        // `BEGIN` guarantees transaction-mode poolers (PgBouncer) check the exact backend pinned
        // to this transaction rather than an arbitrary pooled backend.
        let baseline_sql = pre_commit_guc_reread_sql();
        let baseline = match raw.query_simple(&baseline_sql) {
            Ok(res) => res,
            Err(err) => {
                rollback_if_healthy(raw);
                raw.mark_poisoned();
                return Err(err);
            }
        };
        if baseline.rows.len() != 1 {
            rollback_if_healthy(raw);
            raw.mark_poisoned();
            return Err(PgStoreError::WireProtocol(format!(
                "session baseline check returned {} row(s), expected 1",
                baseline.rows.len()
            )));
        }
        let row = &baseline.rows[0];
        if row.columns().len() != ContextGucStatement::ALL.len() {
            rollback_if_healthy(raw);
            raw.mark_poisoned();
            return Err(PgStoreError::WireProtocol(format!(
                "session baseline check returned {} column(s), expected {}",
                row.columns().len(),
                ContextGucStatement::ALL.len()
            )));
        }
        for (idx, stmt) in ContextGucStatement::ALL.iter().enumerate() {
            let observed = match row.get_str(idx) {
                Ok(v) => v,
                Err(err) => {
                    rollback_if_healthy(raw);
                    raw.mark_poisoned();
                    return Err(err);
                }
            };
            if !observed.is_empty() {
                rollback_if_healthy(raw);
                raw.mark_poisoned();
                return Err(PgStoreError::NonEmptySessionBaseline {
                    guc_name: stmt.guc_name(),
                    observed_len: observed.len(),
                });
            }
        }

        let pid_res = match raw.query_simple(TX_BACKEND_PID_SQL) {
            Ok(res) => res,
            Err(err) => {
                rollback_if_healthy(raw);
                raw.mark_poisoned();
                return Err(err);
            }
        };
        let tx_backend_pid = match pid_res
            .rows
            .first()
            .ok_or_else(|| {
                PgStoreError::WireProtocol(
                    "transaction backend PID query returned no rows".to_owned(),
                )
            })
            .and_then(|row| row.get_u64(0))
            .and_then(|raw_pid| {
                let pid = u32::try_from(raw_pid).map_err(|_| {
                    PgStoreError::WireProtocol(format!(
                        "transaction backend PID {raw_pid} exceeds u32 range"
                    ))
                })?;
                if pid == 0 {
                    return Err(PgStoreError::WireProtocol(
                        "transaction backend PID must be non-zero".to_owned(),
                    ));
                }
                Ok(pid)
            }) {
            Ok(pid) => pid,
            Err(err) => {
                rollback_if_healthy(raw);
                raw.mark_poisoned();
                return Err(err);
            }
        };

        let mut nonce_raw = [0u8; 16];
        if let Err(err) = getrandom::fill(&mut nonce_raw) {
            rollback_if_healthy(raw);
            raw.mark_poisoned();
            return Err(PgStoreError::TransportIo(format!(
                "OS CSPRNG failed while generating transaction nonce: {err}"
            )));
        }
        let virtual_xid = encode_hex_lower(&nonce_raw);

        for (stmt, val) in &bindings {
            if let Err(err) = raw.query_params(stmt.sql(), &[Some(val.as_str())]) {
                rollback_if_healthy(raw);
                raw.mark_poisoned();
                return Err(err);
            }
        }

        Ok(Self {
            conn,
            role,
            isolation,
            tenant_id,
            tx_backend_pid,
            bindings,
            guard_salt_hex,
            context_digest_hex,
            virtual_xid,
            sequence: 0,
            savepoints: SavepointStack::default(),
            journal: Vec::new(),
            audit_sink,
            finished: false,
        })
    }

    /// Return the bound canonical tenant identifier.
    #[must_use]
    pub const fn tenant_id(&self) -> &TenantId {
        &self.tenant_id
    }

    /// Return the authenticated runtime role governing this transaction.
    #[must_use]
    pub const fn role(&self) -> RuntimeRole {
        self.role
    }

    /// Return the PostgreSQL transaction isolation level of this transaction.
    #[must_use]
    pub const fn isolation(&self) -> TxIsolation {
        self.isolation
    }

    /// Return the live PostgreSQL backend process identifier (`pg_backend_pid()`) captured inside
    /// this transaction after `BEGIN`.
    #[must_use]
    pub const fn tx_backend_pid(&self) -> u32 {
        self.tx_backend_pid
    }

    /// Return the transaction correlation nonce bound into every `munio_guc_guard` call for
    /// journal reconciliation (never consumes a permanent 32-bit PostgreSQL transaction ID).
    #[must_use]
    pub fn virtual_xid(&self) -> &str {
        &self.virtual_xid
    }

    /// Return the salted SHA-256 hex digest of the bound 8-GUC context.
    #[must_use]
    pub fn context_digest_hex(&self) -> &str {
        &self.context_digest_hex
    }

    /// Return the guard journal entries recorded so far in this transaction.
    #[must_use]
    pub fn journal(&self) -> &[GuardJournalEntry] {
        &self.journal
    }

    fn record_guard_entry(&mut self, entry: GuardJournalEntry) -> Result<(), PgStoreError> {
        if let Some(sink) = self.audit_sink {
            sink.push(entry.clone())?;
        }
        self.journal.push(entry);
        Ok(())
    }

    /// Execute a closed [`QueryTemplate`] guarded in-band by `munio.munio_guc_guard`.
    ///
    /// # Errors
    ///
    /// Returns [`PgStoreError::ConnectionPoisoned`], [`PgStoreError::AuditSinkOverflow`] (when an
    /// attached [`GuardAuditSink`] is at capacity, rolling back and poisoning the connection),
    /// [`PgStoreError::RoleOperationDenied`], [`PgStoreError::InvalidInput`],
    /// [`PgStoreError::InBandGuardMismatch`] (on SQLSTATE `MU001`, poisoning the connection),
    /// [`PgStoreError::SerializationConflict`] (on `40001`, rolling back cleanly without poisoning
    /// so callers may retry), or [`PgStoreError::ServerError`].
    pub fn execute(
        &mut self,
        template: QueryTemplate,
        args: &[Option<&str>],
    ) -> Result<QueryResult, PgStoreError> {
        self.execute_guarded(
            template.id(),
            template.required_table_operations(),
            template.expected_arg_count(),
            template.sql(),
            args,
        )
    }

    /// Execute a crate-private [`InternalQueryTemplate`] guarded in-band by
    /// `munio.munio_guc_guard`, restricted strictly to [`TxIsolation::Serializable`]
    /// transactions.
    pub(crate) fn execute_internal(
        &mut self,
        template: InternalQueryTemplate,
        args: &[Option<&str>],
    ) -> Result<QueryResult, PgStoreError> {
        if self.isolation != TxIsolation::Serializable {
            return Err(PgStoreError::InvalidInput(format!(
                "internal template `{}` requires TxIsolation::Serializable",
                template.id()
            )));
        }
        self.execute_guarded(
            template.id(),
            template.required_table_operations(),
            template.expected_arg_count(),
            template.sql(),
            args,
        )
    }

    fn execute_guarded(
        &mut self,
        template_id: &'static str,
        required_table_ops: &[(CoreTable, RoleOperation)],
        expected_arg_count: usize,
        sql: &str,
        args: &[Option<&str>],
    ) -> Result<QueryResult, PgStoreError> {
        if self.finished || self.conn.health() == ConnectionHealth::Poisoned {
            return Err(PgStoreError::ConnectionPoisoned);
        }
        for &(table, op) in required_table_ops {
            if !is_role_operation_admitted(self.role, table, op) {
                return Err(PgStoreError::RoleOperationDenied {
                    role: self.role,
                    operation: template_id,
                });
            }
        }
        if args.len() != expected_arg_count {
            return Err(PgStoreError::InvalidInput(format!(
                "template `{template_id}` expects {expected_arg_count} argument(s), got {}",
                args.len()
            )));
        }
        let bound = self.tenant_id.as_str();
        match args.first().copied().flatten() {
            Some(arg_tenant) if arg_tenant == bound => {}
            _ => {
                return Err(PgStoreError::InvalidInput(format!(
                    "template `{template_id}` argument $6 must equal bound tenant_id `{bound}`"
                )));
            }
        }
        reject_forbidden_session_carrier(sql)?;

        let next_seq = self
            .sequence
            .checked_add(1)
            .ok_or_else(|| PgStoreError::InvalidInput("statement sequence overflow".to_owned()))?;
        let seq_str = next_seq.to_string();
        let arg_digest_hex = compute_salted_arg_digest(&self.guard_salt_hex, template_id, args)?;

        let entry = GuardJournalEntry {
            backend_pid: self.tx_backend_pid,
            virtual_xid: self.virtual_xid.clone(),
            sequence: next_seq,
            context_digest_hex: self.context_digest_hex.clone(),
            arg_digest_hex,
        };

        if let Some(sink) = self.audit_sink
            && let Err(err) = sink.check_available()
        {
            rollback_if_healthy(self.conn.conn_mut());
            self.conn.conn_mut().mark_poisoned();
            self.finished = true;
            return Err(err);
        }

        let query_res = {
            let mut params: Vec<Option<&str>> = Vec::with_capacity(args.len() + 5);
            params.push(Some(self.context_digest_hex.as_str()));
            params.push(Some(self.guard_salt_hex.as_str()));
            params.push(Some(seq_str.as_str()));
            params.push(Some(entry.arg_digest_hex.as_str()));
            params.push(Some(self.virtual_xid.as_str()));
            params.extend_from_slice(args);
            self.conn.conn_mut().query_params(sql, &params)
        };

        match query_res {
            Ok(res) => {
                self.sequence = next_seq;
                if let Err(audit_err) = self.record_guard_entry(entry) {
                    rollback_if_healthy(self.conn.conn_mut());
                    self.conn.conn_mut().mark_poisoned();
                    self.finished = true;
                    return Err(audit_err);
                }
                Ok(res)
            }
            Err(PgStoreError::ServerError { ref sqlstate, .. })
                if sqlstate == SQLSTATE_GUC_GUARD_MISMATCH =>
            {
                self.sequence = next_seq;
                let _ = self.record_guard_entry(entry);
                rollback_if_healthy(self.conn.conn_mut());
                self.conn.conn_mut().mark_poisoned();
                self.finished = true;
                Err(PgStoreError::InBandGuardMismatch {
                    sequence: next_seq,
                    template_id,
                })
            }
            Err(PgStoreError::ServerError { ref sqlstate, .. })
                if sqlstate == SQLSTATE_SERIALIZATION_FAILURE =>
            {
                self.sequence = next_seq;
                if let Err(audit_err) = self.record_guard_entry(entry) {
                    rollback_if_healthy(self.conn.conn_mut());
                    self.conn.conn_mut().mark_poisoned();
                    self.finished = true;
                    return Err(audit_err);
                }
                rollback_if_healthy(self.conn.conn_mut());
                self.finished = true;
                Err(PgStoreError::SerializationConflict)
            }
            Err(err @ PgStoreError::ServerError { .. }) => {
                self.sequence = next_seq;
                if let Err(audit_err) = self.record_guard_entry(entry) {
                    rollback_if_healthy(self.conn.conn_mut());
                    self.conn.conn_mut().mark_poisoned();
                    self.finished = true;
                    return Err(audit_err);
                }
                Err(err)
            }
            Err(err) => Err(err),
        }
    }

    /// Create a validated post-binding `SAVEPOINT "<name>"`.
    ///
    /// # Errors
    ///
    /// Returns [`PgStoreError::ConnectionPoisoned`], [`PgStoreError::InvalidSavepoint`], or a
    /// server/transport error.
    pub fn savepoint(&mut self, name: &str) -> Result<(), PgStoreError> {
        if self.finished || self.conn.health() == ConnectionHealth::Poisoned {
            return Err(PgStoreError::ConnectionPoisoned);
        }
        self.savepoints.push(name)?;
        let sql = format!("SAVEPOINT \"{name}\"");
        if let Err(err) = self.conn.conn_mut().query_simple(&sql) {
            let _ = self.savepoints.release(name);
            return Err(err);
        }
        Ok(())
    }

    /// Roll back to a savepoint previously created after context GUC binding.
    ///
    /// Any attempt to roll back to an unknown or pre-binding savepoint aborts the transaction,
    /// poisons the connection, and returns [`PgStoreError::PreBindingSavepointRollback`].
    ///
    /// # Errors
    ///
    /// Returns [`PgStoreError::ConnectionPoisoned`], [`PgStoreError::PreBindingSavepointRollback`],
    /// or a server/transport error.
    pub fn rollback_to_savepoint(&mut self, name: &str) -> Result<(), PgStoreError> {
        if self.finished || self.conn.health() == ConnectionHealth::Poisoned {
            return Err(PgStoreError::ConnectionPoisoned);
        }
        if let Err(err) = self.savepoints.rollback_to(name) {
            rollback_if_healthy(self.conn.conn_mut());
            self.conn.conn_mut().mark_poisoned();
            self.finished = true;
            return Err(err);
        }
        let sql = format!("ROLLBACK TO SAVEPOINT \"{name}\"");
        self.conn.conn_mut().query_simple(&sql)?;
        Ok(())
    }

    /// Release an active post-binding savepoint.
    ///
    /// # Errors
    ///
    /// Returns [`PgStoreError::ConnectionPoisoned`], [`PgStoreError::InvalidSavepoint`], or a
    /// server/transport error.
    pub fn release_savepoint(&mut self, name: &str) -> Result<(), PgStoreError> {
        if self.finished || self.conn.health() == ConnectionHealth::Poisoned {
            return Err(PgStoreError::ConnectionPoisoned);
        }
        self.savepoints.release(name)?;
        let sql = format!("RELEASE SAVEPOINT \"{name}\"");
        self.conn.conn_mut().query_simple(&sql)?;
        Ok(())
    }

    /// Re-verify all 8 bound context GUCs against their expected values and issue `COMMIT`.
    ///
    /// If ANY bound GUC diverged during the transaction, rolls back, poisons the connection, and
    /// returns [`PgStoreError::GucRebindDetected`].
    ///
    /// # Errors
    ///
    /// Returns [`PgStoreError::ConnectionPoisoned`], [`PgStoreError::GucRebindDetected`],
    /// [`PgStoreError::SerializationConflict`], or a server/transport error.
    pub fn commit(mut self) -> Result<Vec<GuardJournalEntry>, PgStoreError> {
        if self.finished || self.conn.health() == ConnectionHealth::Poisoned {
            return Err(PgStoreError::ConnectionPoisoned);
        }
        let reread_sql = pre_commit_guc_reread_sql();
        let reread = match self.conn.conn_mut().query_simple(&reread_sql) {
            Ok(res) => res,
            Err(err) => {
                rollback_if_healthy(self.conn.conn_mut());
                self.conn.conn_mut().mark_poisoned();
                self.finished = true;
                return Err(err);
            }
        };
        if reread.rows.len() != 1 {
            rollback_if_healthy(self.conn.conn_mut());
            self.conn.conn_mut().mark_poisoned();
            self.finished = true;
            return Err(PgStoreError::WireProtocol(format!(
                "pre-commit GUC re-read returned {} row(s), expected 1",
                reread.rows.len()
            )));
        }
        let row = &reread.rows[0];
        if row.columns().len() != ContextGucStatement::ALL.len() {
            rollback_if_healthy(self.conn.conn_mut());
            self.conn.conn_mut().mark_poisoned();
            self.finished = true;
            return Err(PgStoreError::WireProtocol(format!(
                "pre-commit GUC re-read returned {} column(s), expected {}",
                row.columns().len(),
                ContextGucStatement::ALL.len()
            )));
        }

        let mut mismatched: Vec<&'static str> = Vec::new();
        for (idx, (stmt, expected_val)) in self.bindings.iter().enumerate() {
            let observed = match row.get_str(idx) {
                Ok(v) => v,
                Err(err) => {
                    rollback_if_healthy(self.conn.conn_mut());
                    self.conn.conn_mut().mark_poisoned();
                    self.finished = true;
                    return Err(err);
                }
            };
            if observed != expected_val.as_str() {
                mismatched.push(stmt.guc_name());
            }
        }
        if !mismatched.is_empty() {
            rollback_if_healthy(self.conn.conn_mut());
            self.conn.conn_mut().mark_poisoned();
            self.finished = true;
            return Err(PgStoreError::GucRebindDetected(GucRebindAlert::new(
                self.tx_backend_pid,
                self.virtual_xid.clone(),
                mismatched,
            )));
        }

        match self.conn.conn_mut().query_simple("COMMIT") {
            Ok(res) => {
                if res.command_tag != "COMMIT" {
                    self.conn.conn_mut().mark_poisoned();
                    self.finished = true;
                    return Err(PgStoreError::WireProtocol(format!(
                        "COMMIT returned unexpected command tag `{}` (aborted transaction block)",
                        res.command_tag
                    )));
                }
                self.finished = true;
                Ok(core::mem::take(&mut self.journal))
            }
            Err(PgStoreError::ServerError { ref sqlstate, .. })
                if sqlstate == SQLSTATE_SERIALIZATION_FAILURE =>
            {
                self.finished = true;
                Err(PgStoreError::SerializationConflict)
            }
            Err(err) => {
                self.conn.conn_mut().mark_poisoned();
                self.finished = true;
                Err(err)
            }
        }
    }

    /// Explicitly roll back this transaction cleanly without poisoning the connection.
    ///
    /// # Errors
    ///
    /// Returns [`PgStoreError::ConnectionPoisoned`] or a transport/server error (poisons on
    /// failed rollback).
    pub fn rollback(mut self) -> Result<Vec<GuardJournalEntry>, PgStoreError> {
        if self.finished || self.conn.health() == ConnectionHealth::Poisoned {
            return Err(PgStoreError::ConnectionPoisoned);
        }
        match self.conn.conn_mut().query_simple("ROLLBACK") {
            Ok(_) => {
                self.finished = true;
                Ok(core::mem::take(&mut self.journal))
            }
            Err(err) => {
                self.conn.conn_mut().mark_poisoned();
                self.finished = true;
                Err(err)
            }
        }
    }

    /// Cleanly roll back this transaction if it is still open on a healthy connection, poisoning
    /// the connection only if the `ROLLBACK` itself fails.
    pub(crate) fn rollback_if_open(mut self) {
        if self.finished {
            return;
        }
        if self.conn.health() == ConnectionHealth::Healthy
            && self.conn.conn_mut().query_simple("ROLLBACK").is_err()
        {
            self.conn.conn_mut().mark_poisoned();
        }
        self.finished = true;
    }
}

fn rollback_if_healthy<C: PgConnection>(conn: &mut C) {
    if conn.health() == ConnectionHealth::Healthy {
        let _ = conn.query_simple("ROLLBACK");
    }
}

impl<C: PgConnection> Drop for TenantTx<'_, C> {
    fn drop(&mut self) {
        if !self.finished {
            rollback_if_healthy(self.conn.conn_mut());
            self.conn.conn_mut().mark_poisoned();
            self.finished = true;
        }
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    #[kani::unwind(5)]
    #[kani::solver(cadical)]
    fn kani_savepoint_stack_rejects_pre_binding_rollback() {
        const SP_PRE_BINDING: u8 = 0;
        const SP_POST_1: u8 = 1;
        const SP_POST_2: u8 = 2;

        let create_sp1: bool = kani::any();
        let create_sp2: bool = kani::any();
        let target: u8 = kani::any();
        kani::assume(target <= SP_POST_2);

        let mut stack_buf = [0_u8; 2];
        let mut len = 0_usize;
        if create_sp1 {
            stack_buf[len] = SP_POST_1;
            len += 1;
        }
        if create_sp2 {
            stack_buf[len] = SP_POST_2;
            len += 1;
        }

        let new_len = post_binding_rollback_new_len(&stack_buf[..len], &target);
        if target == SP_PRE_BINDING {
            assert!(new_len.is_none());
        } else if target == SP_POST_1 {
            assert_eq!(new_len.is_some(), create_sp1);
            if create_sp1 {
                assert_eq!(new_len, Some(1));
            }
        } else {
            assert_eq!(new_len.is_some(), create_sp2);
            if create_sp2 {
                assert_eq!(new_len, Some(len));
            }
        }
        kani::cover!(new_len.is_some());
        kani::cover!(new_len.is_none());
        kani::cover!(create_sp1 && create_sp2 && new_len == Some(1));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema::{CanonicalPgSchema, validate_schema_admission};
    use crate::wire::{PgRow, PgServerVersion};

    #[test]
    fn all_query_templates_pass_schema_guard_and_carrier_admission() -> Result<(), PgStoreError> {
        let schema = CanonicalPgSchema::build()?;
        let tables: Vec<&str> = CoreTable::ALL.iter().map(|t| t.as_str()).collect();
        let mut templates: Vec<&str> = QueryTemplate::ALL.iter().map(|t| t.sql()).collect();
        templates.extend(InternalQueryTemplate::ALL.iter().map(|t| t.sql()));
        validate_schema_admission(
            schema.full_ddl(),
            &tables,
            RuntimeRole::TENANT_RUNTIME_ROLES,
            &[],
            &templates,
        )?;
        assert_eq!(
            TxIsolation::ReadCommitted.begin_sql(),
            "BEGIN ISOLATION LEVEL READ COMMITTED"
        );
        assert_eq!(
            TxIsolation::RepeatableRead.begin_sql(),
            "BEGIN ISOLATION LEVEL REPEATABLE READ"
        );
        assert_eq!(
            TxIsolation::Serializable.begin_sql(),
            "BEGIN ISOLATION LEVEL SERIALIZABLE"
        );
        assert_eq!(
            QueryTemplate::SelectLatestTrustFloor.id(),
            "select_latest_trust_floor"
        );
        assert!(
            QueryTemplate::UpdateTenantLifecycle
                .sql()
                .contains("revision = revision + 1")
        );
        assert!(
            QueryTemplate::UpdateTenantLifecycle
                .sql()
                .contains("AND revision = $8::bigint RETURNING revision::text")
        );
        let mut seen_ids = std::collections::BTreeSet::new();
        for &tpl in QueryTemplate::ALL {
            reject_forbidden_session_carrier(tpl.sql())?;
            assert!(!tpl.id().is_empty());
            assert!(seen_ids.insert(tpl.id()));
            assert!(tpl.expected_arg_count() >= 1);
            assert!(tpl.sql().contains("$6::uuid"));
            assert!(!tpl.required_operations().is_empty());
            assert!(tpl.required_operations().contains(&tpl.operation()));
            assert!(!tpl.required_table_operations().is_empty());
            assert!(
                tpl.required_table_operations()
                    .contains(&(tpl.table(), tpl.operation()))
            );
        }
        for &tpl in InternalQueryTemplate::ALL {
            reject_forbidden_session_carrier(tpl.sql())?;
            assert!(!tpl.id().is_empty());
            assert!(seen_ids.insert(tpl.id()));
            assert!(tpl.expected_arg_count() >= 1);
            assert!(tpl.sql().contains("$6::uuid"));
            assert!(!tpl.required_table_operations().is_empty());
        }
        Ok(())
    }

    #[test]
    fn forbidden_session_carriers_are_rejected_and_xact_locks_allowed() {
        for forbidden in [
            "LISTEN",
            "SELECT 1; LISTEN",
            "LISTEN tenant_events",
            "SET SESSION work_mem = '8MB'",
            "SET /* comment */ SESSION work_mem = '8MB'",
            "DECLARE c CURSOR WITH HOLD FOR SELECT 1",
            "CREATE TEMP TABLE scratch (id int)",
            "CREATE TEMPORARY TABLE scratch (id int)",
            "SELECT pg_advisory_lock(42)",
            "SELECT \"pg_advisory_lock\"(42)",
            "SELECT U&\"pg_advisory_\\006Cock\"(42)",
            "SELECT pg_catalog . pg_advisory_lock(42)",
            "SELECT pg_advisory_lock_shared(42)",
            "SELECT pg_try_advisory_lock(42)",
            "SELECT pg_try_advisory_lock_shared(42)",
            "SELECT pg_advisory_unlock(42)",
            "SELECT pg_advisory_unlock_shared(42)",
            "SELECT pg_advisory_unlock_all()",
            "SELECT pg_catalog.pg_advisory_lock(42)",
            "SELECT pg_catalog.pg_try_advisory_lock(42)",
            "SELECT pg_catalog.pg_advisory_unlock(42)",
            "SELECT 'unterminated",
        ] {
            assert!(
                matches!(
                    reject_forbidden_session_carrier(forbidden),
                    Err(PgStoreError::ForbiddenSessionCarrier(_))
                ),
                "expected rejection for `{forbidden}`"
            );
        }

        assert!(reject_forbidden_session_carrier("SELECT pg_advisory_xact_lock(42)").is_ok());
        assert!(reject_forbidden_session_carrier("SELECT 1").is_ok());
        assert!(reject_forbidden_session_carrier("SELECT 'LISTEN pg_advisory_lock'").is_ok());
        assert!(
            reject_forbidden_session_carrier("CREATE INDEX idx ON munio.tenants (tenant_id)")
                .is_ok()
        );
        assert!(reject_forbidden_session_carrier("SELECT temp FROM munio.tenants").is_ok());
    }

    #[test]
    fn savepoint_stack_enforces_post_binding_nesting_and_bounds() -> Result<(), PgStoreError> {
        let mut stack = SavepointStack::default();
        assert_eq!(
            stack.rollback_to("sp_before_bind"),
            Err(PgStoreError::PreBindingSavepointRollback)
        );
        assert!(stack.push("Bad-Name").is_err());

        stack.push("sp1")?;
        assert!(stack.push("sp1").is_err());
        stack.push("sp2")?;
        stack.push("sp3")?;
        assert_eq!(stack.active(), &["sp1", "sp2", "sp3"]);

        stack.rollback_to("sp2")?;
        assert_eq!(stack.active(), &["sp1", "sp2"]);

        stack.release("sp2")?;
        assert_eq!(stack.active(), &["sp1"]);
        assert!(stack.release("sp_missing").is_err());

        for i in 1..MAX_ACTIVE_SAVEPOINTS {
            stack.push(&format!("s_{i}"))?;
        }
        assert!(stack.push("s_overflow").is_err());
        Ok(())
    }

    #[test]
    fn salted_context_and_arg_digests_are_deterministic_and_injection_resistant()
    -> Result<(), PgStoreError> {
        let salt_hex = encode_hex_lower(&[0xAB; 16]);
        assert_eq!(salt_hex.len(), 32);

        let bindings: Vec<(ContextGucStatement, String)> = ContextGucStatement::ALL
            .iter()
            .enumerate()
            .map(|(i, &s)| (s, format!("v{i}")))
            .collect();
        let d1 = compute_salted_context_digest(&salt_hex, &bindings)?;
        let d2 = compute_salted_context_digest(&salt_hex, &bindings)?;
        assert_eq!(d1, d2);
        assert_eq!(d1.len(), 64);

        // Length-framing prevents delimiter-collision ambiguity when values contain `|`, `;`, or `:`.
        let mut shifted_a = bindings.clone();
        shifted_a[0].1 = "a|b".to_owned();
        shifted_a[1].1 = "c".to_owned();
        let mut shifted_b = bindings.clone();
        shifted_b[0].1 = "a".to_owned();
        shifted_b[1].1 = "b|c".to_owned();
        assert_ne!(
            compute_salted_context_digest(&salt_hex, &shifted_a)?,
            compute_salted_context_digest(&salt_hex, &shifted_b)?
        );

        let mut reordered = bindings.clone();
        reordered.swap(0, 1);
        assert_eq!(
            compute_salted_context_digest(&salt_hex, &reordered),
            Err(PgStoreError::IncompleteContextBindings)
        );
        assert_eq!(
            compute_salted_context_digest(&salt_hex, &bindings[..3]),
            Err(PgStoreError::IncompleteContextBindings)
        );

        let a1 = compute_salted_arg_digest(&salt_hex, "tpl_a", &[Some("ab"), Some("c")])?;
        let a2 = compute_salted_arg_digest(&salt_hex, "tpl_a", &[Some("a"), Some("bc")])?;
        let a3 = compute_salted_arg_digest(&salt_hex, "tpl_a", &[Some("ab"), None])?;
        assert_ne!(a1, a2);
        assert_ne!(a1, a3);
        Ok(())
    }

    struct ScriptConn {
        role: RuntimeRole,
        health: ConnectionHealth,
        tx_status: PgTransactionStatus,
        reject_poisoned_wire_calls: bool,
        pid_responses: Vec<Result<QueryResult, PgStoreError>>,
        simple: Vec<Result<QueryResult, PgStoreError>>,
        params: Vec<Result<QueryResult, PgStoreError>>,
        simple_log: Vec<String>,
        params_log: Vec<String>,
    }

    impl ScriptConn {
        fn new(
            role: RuntimeRole,
            simple: Vec<Result<QueryResult, PgStoreError>>,
            params: Vec<Result<QueryResult, PgStoreError>>,
        ) -> Self {
            Self {
                role,
                health: ConnectionHealth::Healthy,
                tx_status: PgTransactionStatus::Idle,
                reject_poisoned_wire_calls: true,
                pid_responses: Vec::new(),
                simple,
                params,
                simple_log: Vec::new(),
                params_log: Vec::new(),
            }
        }
    }

    impl PgConnection for ScriptConn {
        fn health(&self) -> ConnectionHealth {
            self.health
        }

        fn transaction_status(&self) -> PgTransactionStatus {
            self.tx_status
        }

        fn mark_poisoned(&mut self) {
            self.health = ConnectionHealth::Poisoned;
        }

        fn query_simple(&mut self, sql: &str) -> Result<QueryResult, PgStoreError> {
            if self.health == ConnectionHealth::Poisoned {
                return if self.reject_poisoned_wire_calls {
                    Err(PgStoreError::ConnectionPoisoned)
                } else {
                    Err(PgStoreError::TransportIo(
                        "unexpected wire call on poisoned connection".to_owned(),
                    ))
                };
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
            if let Some(catalog_res) = crate::schema::mock_canonical_catalog_query(sql) {
                return Ok(catalog_res);
            }
            if sql
                == "SELECT pg_catalog.pg_backend_pid()::bigint, l.virtualtransaction::text FROM pg_catalog.pg_locks l WHERE l.pid = pg_catalog.pg_backend_pid() AND l.locktype = 'virtualxid' LIMIT 1"
            {
                return Ok(QueryResult {
                    rows: vec![PgRow::new(vec![
                        Some("707".to_owned()),
                        Some("3/5001".to_owned()),
                    ])],
                    command_tag: "SELECT 1".to_owned(),
                });
            }
            if sql == TX_BACKEND_PID_SQL {
                self.simple_log.push(sql.to_owned());
                if !self.pid_responses.is_empty() {
                    return self.pid_responses.remove(0);
                }
                return Ok(QueryResult {
                    rows: vec![PgRow::new(vec![Some("707".to_owned())])],
                    command_tag: "SELECT 1".to_owned(),
                });
            }
            self.simple_log.push(sql.to_owned());
            if self.simple.is_empty() {
                return Ok(QueryResult::default());
            }
            self.simple.remove(0)
        }

        fn query_params(
            &mut self,
            sql: &str,
            _params: &[Option<&str>],
        ) -> Result<QueryResult, PgStoreError> {
            if self.health == ConnectionHealth::Poisoned {
                return if self.reject_poisoned_wire_calls {
                    Err(PgStoreError::ConnectionPoisoned)
                } else {
                    Err(PgStoreError::TransportIo(
                        "unexpected wire call on poisoned connection".to_owned(),
                    ))
                };
            }
            self.params_log.push(sql.to_owned());
            if self.params.is_empty() {
                return Ok(QueryResult::default());
            }
            self.params.remove(0)
        }

        fn backend_pid(&self) -> u32 {
            707
        }

        fn server_version(&self) -> Option<PgServerVersion> {
            Some(PgServerVersion {
                major: 17,
                minor: 12,
                is_prerelease: false,
            })
        }
    }

    fn verify_script(
        role: RuntimeRole,
        simple: Vec<Result<QueryResult, PgStoreError>>,
        params: Vec<Result<QueryResult, PgStoreError>>,
    ) -> Result<VerifiedCatalogConnection<ScriptConn>, PgStoreError> {
        let mut full_simple = vec![
            Ok(QueryResult::default()), // BEGIN (pool probe)
            Ok(QueryResult::default()), // ROLLBACK (pool probe)
        ];
        full_simple.extend(simple);
        let role_verified = crate::roles::VerifiedRoleConnection::establish(
            ScriptConn::new(role, full_simple, params),
            role,
        )?;
        VerifiedCatalogConnection::verify(role_verified)
    }

    fn empty_baseline_result() -> Result<QueryResult, PgStoreError> {
        Ok(QueryResult {
            rows: vec![PgRow::new(vec![
                Some(String::new());
                ContextGucStatement::ALL.len()
            ])],
            command_tag: "SELECT 1".to_owned(),
        })
    }

    fn sample_resolved_context() -> Result<(ResolvedTenantContext, ActionScope), PgStoreError> {
        use munio_contracts::digest::Sha256Digest;
        use munio_contracts::ids::{PrincipalId, TenantId};
        use munio_tenancy::error::TenancyError;
        use munio_tenancy::identity::{
            AuthAssurance, IdentityVerifier, IssuerId, OrgScope, PrincipalBinding, PrincipalKind,
            RequestId, SubjectId, TenantResolutionRequest, VerifiedClaims, resolve_tenant_context,
            verify_identity,
        };
        use munio_tenancy::tenant::{
            CanonicalSlug, DataResidencyPolicy, RegionId, Tenant, TenantQuotas,
        };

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

        let tenant_id = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789cc")?;
        let region = RegionId::parse("eu-west-1")?;
        let residency = DataResidencyPolicy::new(region.clone(), vec![region], false)?;
        let mut tenant = Tenant::new_provisioning(
            tenant_id.clone(),
            CanonicalSlug::parse("tenant-unit-1")?,
            "Unit Tenant",
            None,
            residency,
            TenantQuotas::new(10, 10, 4, 4)?,
        )?;
        tenant.activate()?;

        let principal_id = PrincipalId::parse("operator-unit-1")
            .map_err(|e| PgStoreError::InvalidInput(e.to_string()))?;
        let issuer = IssuerId::parse("https://idp.munio.example")?;
        let subject = SubjectId::parse("sub-unit-1")?;
        let claims = VerifiedClaims {
            principal_id: principal_id.clone(),
            kind: PrincipalKind::Human,
            issuer: issuer.clone(),
            subject: subject.clone(),
            assurance: AuthAssurance::PhishingResistantMfa,
        };
        let identity = verify_identity(&StubVerifier, &claims)?;
        let binding = PrincipalBinding::new(
            tenant_id,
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
            request_id: RequestId::parse("req-unit-1")?,
            policy_revision: Sha256Digest::from_bytes([0x22; 32]),
            recovery_generation: 0,
            now_unix_secs: 1_700_000_100,
            allow_ai_assistant: false,
        };
        let resolved = resolve_tenant_context(&req, &tenant, Some(&binding), None, None)?;
        Ok((resolved, action))
    }

    #[test]
    fn tenant_tx_covers_begin_execute_savepoint_commit_and_rollback_error_paths()
    -> Result<(), PgStoreError> {
        let (resolved, action) = sample_resolved_context()?;
        let tenant_str = resolved.tenant_id().as_str().to_owned();
        let good_salt = [0x5Au8; 16];

        // 1. Poisoned connection refused.
        let mut poisoned = verify_script(RuntimeRole::App, vec![], vec![])?;
        poisoned.conn_mut().mark_poisoned();
        assert!(matches!(
            TenantTx::begin(
                &mut poisoned,
                &resolved,
                &action,
                None,
                &good_salt,
                TxIsolation::ReadCommitted,
            ),
            Err(PgStoreError::ConnectionPoisoned)
        ));

        // 1b. Non-idle connection refused and poisoned before touching baseline or BEGIN.
        let mut non_idle = verify_script(RuntimeRole::App, vec![], vec![])?;
        non_idle.conn_mut().tx_status = PgTransactionStatus::InTransaction;
        assert!(matches!(
            TenantTx::begin(
                &mut non_idle,
                &resolved,
                &action,
                None,
                &good_salt,
                TxIsolation::ReadCommitted,
            ),
            Err(PgStoreError::WireProtocol(_))
        ));
        assert_eq!(non_idle.health(), ConnectionHealth::Poisoned);

        // 2. Non-tenant role refused.
        let mut resolver_conn = verify_script(RuntimeRole::Resolver, vec![], vec![])?;
        assert!(matches!(
            TenantTx::begin(
                &mut resolver_conn,
                &resolved,
                &action,
                None,
                &good_salt,
                TxIsolation::ReadCommitted,
            ),
            Err(PgStoreError::RoleOperationDenied { .. })
        ));

        // 3. Short, long, and all-zero salts refused.
        let mut c = verify_script(RuntimeRole::App, vec![], vec![])?;
        for bad_salt in [&[1u8; 15][..], &[1u8; 65][..], &[0u8; 16][..]] {
            assert!(matches!(
                TenantTx::begin(
                    &mut c,
                    &resolved,
                    &action,
                    None,
                    bad_salt,
                    TxIsolation::ReadCommitted,
                ),
                Err(PgStoreError::InvalidGuardSalt)
            ));
        }

        // 4. Non-empty session baseline on ANY of the 8 GUCs (including non-tenant_id) rolls back
        //    and poisons conn inside the pinned transaction.
        let mut leaky_cols = vec![Some(String::new()); ContextGucStatement::ALL.len()];
        leaky_cols[3] = Some("stale-scope".to_owned());
        let mut leaky = verify_script(
            RuntimeRole::App,
            vec![
                Ok(QueryResult::default()), // BEGIN
                Ok(QueryResult {
                    rows: vec![PgRow::new(leaky_cols)],
                    command_tag: "SELECT 1".to_owned(),
                }),
                Ok(QueryResult::default()), // ROLLBACK
            ],
            vec![],
        )?;
        leaky.conn_mut().simple_log.clear();
        assert!(matches!(
            TenantTx::begin(
                &mut leaky,
                &resolved,
                &action,
                None,
                &good_salt,
                TxIsolation::ReadCommitted,
            ),
            Err(PgStoreError::NonEmptySessionBaseline {
                guc_name,
                observed_len: 11,
            }) if guc_name == ContextGucStatement::ALL[3].guc_name()
        ));
        assert_eq!(leaky.health(), ConnectionHealth::Poisoned);
        assert_eq!(
            leaky.conn_mut().simple_log,
            vec![
                TxIsolation::ReadCommitted.begin_sql().to_owned(),
                pre_commit_guc_reread_sql(),
                "ROLLBACK".to_owned(),
            ]
        );

        // 5. Baseline returning zero rows or I/O error rolls back and poisons connection.
        let mut no_baseline_rows = verify_script(
            RuntimeRole::App,
            vec![
                Ok(QueryResult::default()), // BEGIN
                Ok(QueryResult::default()), // 0 rows
                Ok(QueryResult::default()), // ROLLBACK
            ],
            vec![],
        )?;
        assert!(matches!(
            TenantTx::begin(
                &mut no_baseline_rows,
                &resolved,
                &action,
                None,
                &good_salt,
                TxIsolation::ReadCommitted,
            ),
            Err(PgStoreError::WireProtocol(_))
        ));
        assert_eq!(no_baseline_rows.health(), ConnectionHealth::Poisoned);

        let mut baseline_io_err = verify_script(
            RuntimeRole::App,
            vec![
                Ok(QueryResult::default()), // BEGIN
                Err(PgStoreError::TransportIo("baseline io".to_owned())),
                Ok(QueryResult::default()), // ROLLBACK
            ],
            vec![],
        )?;
        assert!(matches!(
            TenantTx::begin(
                &mut baseline_io_err,
                &resolved,
                &action,
                None,
                &good_salt,
                TxIsolation::ReadCommitted,
            ),
            Err(PgStoreError::TransportIo(_))
        ));
        assert_eq!(baseline_io_err.health(), ConnectionHealth::Poisoned);

        // 6. BEGIN failure poisons connection before touching baseline.
        let mut begin_err = verify_script(
            RuntimeRole::App,
            vec![Err(PgStoreError::TransportIo("begin fail".to_owned()))],
            vec![],
        )?;
        assert!(matches!(
            TenantTx::begin(
                &mut begin_err,
                &resolved,
                &action,
                None,
                &good_salt,
                TxIsolation::ReadCommitted,
            ),
            Err(PgStoreError::TransportIo(_))
        ));
        assert_eq!(begin_err.health(), ConnectionHealth::Poisoned);

        // 7. GUC binding failure rolls back & poisons connection.
        let mut guc_err = verify_script(
            RuntimeRole::App,
            vec![Ok(QueryResult::default()), empty_baseline_result()],
            vec![Err(PgStoreError::TransportIo("set_config fail".to_owned()))],
        )?;
        assert!(matches!(
            TenantTx::begin(
                &mut guc_err,
                &resolved,
                &action,
                None,
                &good_salt,
                TxIsolation::ReadCommitted,
            ),
            Err(PgStoreError::TransportIo(_))
        ));
        assert_eq!(guc_err.health(), ConnectionHealth::Poisoned);

        // 8. Execute wrong arg count, generic server error, audit sink retention, savepoint error,
        //    and clean rollback, plus exact BEGIN -> baseline -> pg_backend_pid ordering.
        let sink = GuardAuditSink::new();
        let mut exec_conn = verify_script(
            RuntimeRole::App,
            vec![
                Ok(QueryResult::default()), // BEGIN
                empty_baseline_result(),
                Err(PgStoreError::TransportIo("sp fail".to_owned())),
                Ok(QueryResult::default()), // ROLLBACK
            ],
            vec![
                Ok(QueryResult::default()),
                Ok(QueryResult::default()),
                Ok(QueryResult::default()),
                Ok(QueryResult::default()),
                Ok(QueryResult::default()),
                Ok(QueryResult::default()),
                Ok(QueryResult::default()),
                Ok(QueryResult::default()),
                Err(PgStoreError::ServerError {
                    sqlstate: "22P02".to_owned(),
                    message: "bad syntax".to_owned(),
                }),
                Ok(QueryResult::default()),
            ],
        )?;
        exec_conn.conn_mut().simple_log.clear();
        let mut tx = TenantTx::begin_with_audit_sink(
            &mut exec_conn,
            &resolved,
            &action,
            None,
            &good_salt,
            TxIsolation::ReadCommitted,
            Some(&sink),
        )?;
        assert_eq!(
            tx.conn.conn_mut().simple_log,
            vec![
                TxIsolation::ReadCommitted.begin_sql().to_owned(),
                pre_commit_guc_reread_sql(),
                TX_BACKEND_PID_SQL.to_owned(),
            ]
        );
        assert_eq!(tx.tenant_id().as_str(), tenant_str);
        assert_eq!(tx.role(), RuntimeRole::App);
        assert_eq!(tx.virtual_xid().len(), 32);
        assert!(
            tx.virtual_xid()
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        );
        assert_eq!(tx.context_digest_hex().len(), 64);
        assert!(tx.journal().is_empty());

        assert!(matches!(
            tx.execute(QueryTemplate::SelectLatestTrustFloor, &[]),
            Err(PgStoreError::InvalidInput(_))
        ));
        assert!(matches!(
            tx.execute(
                QueryTemplate::SelectLatestTrustFloor,
                &[Some(tenant_str.as_str())]
            ),
            Err(PgStoreError::ServerError { ref sqlstate, .. }) if sqlstate == "22P02"
        ));
        let _ = tx.execute(
            QueryTemplate::SelectLatestTrustFloor,
            &[Some(tenant_str.as_str())],
        )?;
        assert_eq!(tx.journal().len(), 2);
        assert_eq!(sink.snapshot()?.len(), 2);
        assert!(matches!(
            tx.savepoint("sp_fail"),
            Err(PgStoreError::TransportIo(_))
        ));
        let entries = tx.rollback()?;
        assert_eq!(entries.len(), 2);
        assert_eq!(exec_conn.health(), ConnectionHealth::Healthy);

        // 9. Execute-time 40001 rolls back cleanly WITHOUT poisoning connection.
        let mut exec_40001 = verify_script(
            RuntimeRole::App,
            vec![
                Ok(QueryResult::default()), // BEGIN
                empty_baseline_result(),
                Ok(QueryResult::default()), // ROLLBACK
            ],
            vec![
                Ok(QueryResult::default()),
                Ok(QueryResult::default()),
                Ok(QueryResult::default()),
                Ok(QueryResult::default()),
                Ok(QueryResult::default()),
                Ok(QueryResult::default()),
                Ok(QueryResult::default()),
                Ok(QueryResult::default()),
                Err(PgStoreError::ServerError {
                    sqlstate: SQLSTATE_SERIALIZATION_FAILURE.to_owned(),
                    message: "could not serialize access".to_owned(),
                }),
            ],
        )?;
        let mut tx_40001 = TenantTx::begin(
            &mut exec_40001,
            &resolved,
            &action,
            None,
            &good_salt,
            TxIsolation::Serializable,
        )?;
        assert_eq!(
            tx_40001.execute(
                QueryTemplate::SelectLatestTrustFloor,
                &[Some(tenant_str.as_str())]
            ),
            Err(PgStoreError::SerializationConflict)
        );
        drop(tx_40001);
        assert_eq!(exec_40001.health(), ConnectionHealth::Healthy);

        // 10. Commit reread error, reread empty rows, commit returning ROLLBACK tag on aborted tx,
        //     commit 40001, commit generic error, rollback error.
        let mut commit_reread_err = verify_script(
            RuntimeRole::App,
            vec![
                Ok(QueryResult::default()), // BEGIN
                empty_baseline_result(),
                Err(PgStoreError::TransportIo("reread fail".to_owned())),
            ],
            vec![],
        )?;
        let tx = TenantTx::begin(
            &mut commit_reread_err,
            &resolved,
            &action,
            None,
            &good_salt,
            TxIsolation::ReadCommitted,
        )?;
        assert!(matches!(tx.commit(), Err(PgStoreError::TransportIo(_))));
        assert_eq!(commit_reread_err.health(), ConnectionHealth::Poisoned);

        let mut commit_reread_empty = verify_script(
            RuntimeRole::App,
            vec![
                Ok(QueryResult::default()), // BEGIN
                empty_baseline_result(),
                Ok(QueryResult::default()),
            ],
            vec![],
        )?;
        let tx = TenantTx::begin(
            &mut commit_reread_empty,
            &resolved,
            &action,
            None,
            &good_salt,
            TxIsolation::ReadCommitted,
        )?;
        assert!(matches!(tx.commit(), Err(PgStoreError::WireProtocol(_))));
        assert_eq!(commit_reread_empty.health(), ConnectionHealth::Poisoned);

        let bindings = resolved.context_guc_bindings(&action, None)?;
        let matching_row = PgRow::new(bindings.iter().map(|(_, v)| Some(v.clone())).collect());

        let mut commit_aborted_rollback_tag = verify_script(
            RuntimeRole::App,
            vec![
                Ok(QueryResult::default()), // BEGIN
                empty_baseline_result(),
                Ok(QueryResult {
                    rows: vec![matching_row.clone()],
                    command_tag: "SELECT 1".to_owned(),
                }),
                Ok(QueryResult {
                    rows: vec![],
                    command_tag: "ROLLBACK".to_owned(),
                }),
            ],
            vec![],
        )?;
        let tx = TenantTx::begin(
            &mut commit_aborted_rollback_tag,
            &resolved,
            &action,
            None,
            &good_salt,
            TxIsolation::ReadCommitted,
        )?;
        assert!(matches!(tx.commit(), Err(PgStoreError::WireProtocol(_))));
        assert_eq!(
            commit_aborted_rollback_tag.health(),
            ConnectionHealth::Poisoned
        );

        let mut commit_40001 = verify_script(
            RuntimeRole::App,
            vec![
                Ok(QueryResult::default()), // BEGIN
                empty_baseline_result(),
                Ok(QueryResult {
                    rows: vec![matching_row.clone()],
                    command_tag: "SELECT 1".to_owned(),
                }),
                Err(PgStoreError::ServerError {
                    sqlstate: "40001".to_owned(),
                    message: "serialization".to_owned(),
                }),
            ],
            vec![],
        )?;
        let tx = TenantTx::begin(
            &mut commit_40001,
            &resolved,
            &action,
            None,
            &good_salt,
            TxIsolation::Serializable,
        )?;
        assert_eq!(tx.commit(), Err(PgStoreError::SerializationConflict));
        assert_eq!(commit_40001.health(), ConnectionHealth::Healthy);

        let mut commit_non_40001 = verify_script(
            RuntimeRole::App,
            vec![
                Ok(QueryResult::default()), // BEGIN
                empty_baseline_result(),
                Ok(QueryResult {
                    rows: vec![matching_row.clone()],
                    command_tag: "SELECT 1".to_owned(),
                }),
                Err(PgStoreError::ServerError {
                    sqlstate: "23505".to_owned(),
                    message: "unique_violation".to_owned(),
                }),
            ],
            vec![],
        )?;
        let tx = TenantTx::begin(
            &mut commit_non_40001,
            &resolved,
            &action,
            None,
            &good_salt,
            TxIsolation::Serializable,
        )?;
        assert!(matches!(
            tx.commit(),
            Err(PgStoreError::ServerError { ref sqlstate, .. }) if sqlstate == "23505"
        ));
        assert_eq!(commit_non_40001.health(), ConnectionHealth::Poisoned);

        let mut commit_gen_err = verify_script(
            RuntimeRole::App,
            vec![
                Ok(QueryResult::default()), // BEGIN
                empty_baseline_result(),
                Ok(QueryResult {
                    rows: vec![matching_row],
                    command_tag: "SELECT 1".to_owned(),
                }),
                Err(PgStoreError::TransportIo("commit io".to_owned())),
            ],
            vec![],
        )?;
        let tx = TenantTx::begin(
            &mut commit_gen_err,
            &resolved,
            &action,
            None,
            &good_salt,
            TxIsolation::Serializable,
        )?;
        assert!(matches!(tx.commit(), Err(PgStoreError::TransportIo(_))));
        assert_eq!(commit_gen_err.health(), ConnectionHealth::Poisoned);

        let mut rb_err_conn = verify_script(
            RuntimeRole::App,
            vec![
                Ok(QueryResult::default()), // BEGIN
                empty_baseline_result(),
                Err(PgStoreError::TransportIo("rb io".to_owned())),
            ],
            vec![],
        )?;
        let tx = TenantTx::begin(
            &mut rb_err_conn,
            &resolved,
            &action,
            None,
            &good_salt,
            TxIsolation::ReadCommitted,
        )?;
        assert!(matches!(tx.rollback(), Err(PgStoreError::TransportIo(_))));
        assert_eq!(rb_err_conn.health(), ConnectionHealth::Poisoned);

        // 11. Poisoned mid-tx rejects execute / savepoint / rollback_to / release / commit / rollback
        //     at the TenantTx guard BEFORE reaching the wire (including Drop skipping ROLLBACK).
        let mut mid_poison = verify_script(
            RuntimeRole::App,
            vec![Ok(QueryResult::default()), empty_baseline_result()],
            vec![],
        )?;
        mid_poison.conn_mut().reject_poisoned_wire_calls = false;
        let mut tx = TenantTx::begin(
            &mut mid_poison,
            &resolved,
            &action,
            None,
            &good_salt,
            TxIsolation::ReadCommitted,
        )?;
        tx.conn.conn_mut().mark_poisoned();
        assert!(matches!(
            tx.execute(
                QueryTemplate::SelectLatestTrustFloor,
                &[Some(tenant_str.as_str())]
            ),
            Err(PgStoreError::ConnectionPoisoned)
        ));
        assert_eq!(tx.savepoint("sp1"), Err(PgStoreError::ConnectionPoisoned));
        assert_eq!(
            tx.rollback_to_savepoint("sp1"),
            Err(PgStoreError::ConnectionPoisoned)
        );
        assert_eq!(
            tx.release_savepoint("sp1"),
            Err(PgStoreError::ConnectionPoisoned)
        );
        assert_eq!(tx.commit(), Err(PgStoreError::ConnectionPoisoned));
        assert_eq!(mid_poison.backend_pid(), 707);
        assert!(mid_poison.server_version().is_some());

        let mut mid_poison_rb = verify_script(
            RuntimeRole::App,
            vec![Ok(QueryResult::default()), empty_baseline_result()],
            vec![],
        )?;
        mid_poison_rb.conn_mut().reject_poisoned_wire_calls = false;
        let tx_rb = TenantTx::begin(
            &mut mid_poison_rb,
            &resolved,
            &action,
            None,
            &good_salt,
            TxIsolation::ReadCommitted,
        )?;
        tx_rb.conn.conn_mut().mark_poisoned();
        assert_eq!(tx_rb.rollback(), Err(PgStoreError::ConnectionPoisoned));

        // 13. pre_commit_guc_reread_sql emits canonical COALESCE(current_setting(...), '')
        //     projections for every ContextGucStatement in canonical order.
        let reread_sql = pre_commit_guc_reread_sql();
        let expected_cols: Vec<String> = ContextGucStatement::ALL
            .iter()
            .map(|stmt| format!("COALESCE(current_setting('{}', true), '')", stmt.guc_name()))
            .collect();
        assert_eq!(reread_sql, format!("SELECT {}", expected_cols.join(", ")));

        // 14. TenantTx captures live pg_backend_pid() inside BEGIN (PgBouncer reassignment
        //     resilience) and rejects missing/zero/overflow/errored PID queries.
        let mut pgbouncer_conn = verify_script(
            RuntimeRole::App,
            vec![
                Ok(QueryResult::default()), // BEGIN
                empty_baseline_result(),
                Ok(QueryResult {
                    rows: vec![PgRow::new(vec![
                        Some(
                            "0193a8b2-7c4d-7e01-8a9b-0123456789dd".to_owned()
                        );
                        ContextGucStatement::ALL.len()
                    ])],
                    command_tag: "SELECT 1".to_owned(),
                }), // tampered pre-commit reread
                Ok(QueryResult::default()), // ROLLBACK
            ],
            vec![],
        )?;
        pgbouncer_conn.conn_mut().pid_responses = vec![Ok(QueryResult {
            rows: vec![PgRow::new(vec![Some("9099".to_owned())])],
            command_tag: "SELECT 1".to_owned(),
        })];
        let startup_pid = pgbouncer_conn.backend_pid();
        let mut tx_pgb = TenantTx::begin(
            &mut pgbouncer_conn,
            &resolved,
            &action,
            None,
            &good_salt,
            TxIsolation::RepeatableRead,
        )?;
        assert_eq!(tx_pgb.tx_backend_pid(), 9099);
        assert_ne!(startup_pid, 9099);
        // Client-side bound tenant_id check rejects wrong UUID and None BEFORE dispatching or
        // incrementing the statement sequence.
        assert!(matches!(
            tx_pgb.execute(
                QueryTemplate::SelectLatestTrustFloor,
                &[Some("0193a8b2-7c4d-7e01-8a9b-0123456789dd")]
            ),
            Err(PgStoreError::InvalidInput(_))
        ));
        assert!(matches!(
            tx_pgb.execute(QueryTemplate::SelectLatestTrustFloor, &[None]),
            Err(PgStoreError::InvalidInput(_))
        ));
        assert!(tx_pgb.journal().is_empty());
        let _ = tx_pgb.execute(
            QueryTemplate::SelectLatestTrustFloor,
            &[Some(tenant_str.as_str())],
        )?;
        assert_eq!(tx_pgb.journal()[0].backend_pid, 9099);
        let rebind_err = tx_pgb.commit();
        assert!(matches!(
            rebind_err,
            Err(PgStoreError::GucRebindDetected(ref alert)) if alert.backend_pid() == 9099
        ));
        assert_eq!(pgbouncer_conn.health(), ConnectionHealth::Poisoned);

        for bad_pid_res in [
            Err(PgStoreError::TransportIo("pid io fail".to_owned())),
            Ok(QueryResult::default()),
            Ok(QueryResult {
                rows: vec![PgRow::new(vec![Some("0".to_owned())])],
                command_tag: "SELECT 1".to_owned(),
            }),
            Ok(QueryResult {
                rows: vec![PgRow::new(vec![Some(
                    (u64::from(u32::MAX) + 1).to_string(),
                )])],
                command_tag: "SELECT 1".to_owned(),
            }),
        ] {
            let mut bad_pid_conn = verify_script(
                RuntimeRole::App,
                vec![
                    Ok(QueryResult::default()), // BEGIN
                    empty_baseline_result(),
                    Ok(QueryResult::default()), // ROLLBACK
                ],
                vec![],
            )?;
            bad_pid_conn.conn_mut().pid_responses = vec![bad_pid_res];
            assert!(
                TenantTx::begin(
                    &mut bad_pid_conn,
                    &resolved,
                    &action,
                    None,
                    &good_salt,
                    TxIsolation::ReadCommitted,
                )
                .is_err()
            );
            assert_eq!(bad_pid_conn.health(), ConnectionHealth::Poisoned);
        }

        // 15. rollback_if_open cleanly rolls back without poisoning when ROLLBACK succeeds,
        //     poisons when ROLLBACK fails, and is a no-op when already finished.
        let mut clean_rb_open = verify_script(
            RuntimeRole::App,
            vec![
                Ok(QueryResult::default()), // BEGIN
                empty_baseline_result(),
                Ok(QueryResult::default()), // ROLLBACK
            ],
            vec![],
        )?;
        let tx_clean = TenantTx::begin(
            &mut clean_rb_open,
            &resolved,
            &action,
            None,
            &good_salt,
            TxIsolation::ReadCommitted,
        )?;
        tx_clean.rollback_if_open();
        assert_eq!(clean_rb_open.health(), ConnectionHealth::Healthy);

        let mut fail_rb_open = verify_script(
            RuntimeRole::App,
            vec![
                Ok(QueryResult::default()), // BEGIN
                empty_baseline_result(),
                Err(PgStoreError::TransportIo("rollback io fail".to_owned())),
            ],
            vec![],
        )?;
        let tx_fail_rb = TenantTx::begin(
            &mut fail_rb_open,
            &resolved,
            &action,
            None,
            &good_salt,
            TxIsolation::ReadCommitted,
        )?;
        tx_fail_rb.rollback_if_open();
        assert_eq!(fail_rb_open.health(), ConnectionHealth::Poisoned);

        let mut already_finished = verify_script(
            RuntimeRole::App,
            vec![
                Ok(QueryResult::default()), // BEGIN
                empty_baseline_result(),
                Ok(QueryResult::default()), // ROLLBACK on 40001
            ],
            vec![
                Ok(QueryResult::default()),
                Ok(QueryResult::default()),
                Ok(QueryResult::default()),
                Ok(QueryResult::default()),
                Ok(QueryResult::default()),
                Ok(QueryResult::default()),
                Ok(QueryResult::default()),
                Ok(QueryResult::default()),
                Err(PgStoreError::ServerError {
                    sqlstate: SQLSTATE_SERIALIZATION_FAILURE.to_owned(),
                    message: "serialization".to_owned(),
                }),
            ],
        )?;
        let mut tx_done = TenantTx::begin(
            &mut already_finished,
            &resolved,
            &action,
            None,
            &good_salt,
            TxIsolation::Serializable,
        )?;
        assert_eq!(
            tx_done.execute(
                QueryTemplate::SelectLatestTrustFloor,
                &[Some(tenant_str.as_str())]
            ),
            Err(PgStoreError::SerializationConflict)
        );
        tx_done.rollback_if_open();
        assert_eq!(already_finished.health(), ConnectionHealth::Healthy);

        // 16. Internal templates reject non-Serializable isolation, and malformed baseline or
        //     pre-commit GUC shapes (NULL column, wrong column count, or extra rows) poison and
        //     fail closed with WireProtocol.
        let mut non_ser_conn = verify_script(
            RuntimeRole::App,
            vec![
                Ok(QueryResult::default()), // BEGIN
                empty_baseline_result(),
                Ok(QueryResult::default()), // ROLLBACK
            ],
            vec![],
        )?;
        let mut tx_rc = TenantTx::begin(
            &mut non_ser_conn,
            &resolved,
            &action,
            None,
            &good_salt,
            TxIsolation::ReadCommitted,
        )?;
        assert_eq!(tx_rc.isolation(), TxIsolation::ReadCommitted);
        assert!(matches!(
            tx_rc.execute_internal(
                InternalQueryTemplate::InsertTrustFloor,
                &[Some(tenant_str.as_str()), Some("1"), Some("aa")],
            ),
            Err(PgStoreError::InvalidInput(_))
        ));
        let _ = tx_rc.rollback()?;

        for bad_baseline in [
            QueryResult {
                rows: vec![
                    PgRow::new(vec![Some(String::new()); ContextGucStatement::ALL.len()]),
                    PgRow::new(vec![Some(String::new()); ContextGucStatement::ALL.len()]),
                ],
                command_tag: "SELECT 2".to_owned(),
            },
            QueryResult {
                rows: vec![PgRow::new(vec![Some(String::new()); 2])],
                command_tag: "SELECT 1".to_owned(),
            },
            QueryResult {
                rows: vec![PgRow::new(vec![None; ContextGucStatement::ALL.len()])],
                command_tag: "SELECT 1".to_owned(),
            },
        ] {
            let mut bad_base_conn = verify_script(
                RuntimeRole::App,
                vec![
                    Ok(QueryResult::default()), // BEGIN
                    Ok(bad_baseline),
                    Ok(QueryResult::default()), // ROLLBACK
                ],
                vec![],
            )?;
            assert!(matches!(
                TenantTx::begin(
                    &mut bad_base_conn,
                    &resolved,
                    &action,
                    None,
                    &good_salt,
                    TxIsolation::ReadCommitted,
                ),
                Err(PgStoreError::WireProtocol(_))
            ));
            assert_eq!(bad_base_conn.health(), ConnectionHealth::Poisoned);
        }

        for bad_reread in [
            QueryResult {
                rows: vec![
                    PgRow::new(vec![Some(String::new()); ContextGucStatement::ALL.len()]),
                    PgRow::new(vec![Some(String::new()); ContextGucStatement::ALL.len()]),
                ],
                command_tag: "SELECT 2".to_owned(),
            },
            QueryResult {
                rows: vec![PgRow::new(vec![Some(String::new()); 2])],
                command_tag: "SELECT 1".to_owned(),
            },
            QueryResult {
                rows: vec![PgRow::new(vec![None; ContextGucStatement::ALL.len()])],
                command_tag: "SELECT 1".to_owned(),
            },
        ] {
            let mut bad_rr_conn = verify_script(
                RuntimeRole::App,
                vec![
                    Ok(QueryResult::default()), // BEGIN
                    empty_baseline_result(),
                    Ok(bad_reread),
                    Ok(QueryResult::default()), // ROLLBACK
                ],
                vec![],
            )?;
            let tx_rr = TenantTx::begin(
                &mut bad_rr_conn,
                &resolved,
                &action,
                None,
                &good_salt,
                TxIsolation::ReadCommitted,
            )?;
            assert!(matches!(tx_rr.commit(), Err(PgStoreError::WireProtocol(_))));
            assert_eq!(bad_rr_conn.health(), ConnectionHealth::Poisoned);
        }

        // 17. Bounded GuardAuditSink saturation fails closed BEFORE executing the next statement,
        //     rolls back, and poisons the connection.
        let small_sink = GuardAuditSink::with_capacity_limit(1)?;
        let mut cap_conn = verify_script(
            RuntimeRole::App,
            vec![
                Ok(QueryResult::default()), // BEGIN
                empty_baseline_result(),
                Ok(QueryResult::default()), // ROLLBACK on overflow
            ],
            vec![],
        )?;
        let mut tx_cap = TenantTx::begin_with_audit_sink(
            &mut cap_conn,
            &resolved,
            &action,
            None,
            &good_salt,
            TxIsolation::ReadCommitted,
            Some(&small_sink),
        )?;
        let _ = tx_cap.execute(
            QueryTemplate::SelectLatestTrustFloor,
            &[Some(tenant_str.as_str())],
        )?;
        assert_eq!(small_sink.snapshot()?.len(), 1);
        let params_before_overflow = tx_cap.conn.conn_mut().params_log.len();
        assert_eq!(
            tx_cap.execute(
                QueryTemplate::SelectLatestTrustFloor,
                &[Some(tenant_str.as_str())]
            ),
            Err(PgStoreError::AuditSinkOverflow {
                capacity: 1,
                overflow_count: 1,
            })
        );
        // Must have rejected before dispatching the SQL statement over the wire.
        assert_eq!(
            tx_cap.conn.conn_mut().params_log.len(),
            params_before_overflow
        );
        drop(tx_cap);
        assert_eq!(cap_conn.health(), ConnectionHealth::Poisoned);

        Ok(())
    }
}

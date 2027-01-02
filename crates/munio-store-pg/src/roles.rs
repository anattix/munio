//! Normative PostgreSQL runtime role register, table-operation allowlist, and role posture
//! verification.
//!
//! Every runtime process authenticates under its own non-owner, non-superuser, non-`BYPASSRLS`
//! PostgreSQL role. Worker connections are never substituted with `munio_app`, and read-only roles
//! are never granted mutation privileges.

use std::collections::BTreeSet;

use crate::error::PgStoreError;
use crate::wire::{
    ConnectionHealth, PgBouncerMode, PgConnection, PgServerVersion, PgTransactionStatus,
    enforce_postgres_version_floor, probe_connection_pooling,
};

/// Normative PostgreSQL runtime roles registered for Munio server processes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RuntimeRole {
    /// Server API request path (`munio_app`).
    App,
    /// Outbox dispatcher worker (`munio_worker_outbox`).
    WorkerOutbox,
    /// Campaign and lease scheduler worker (`munio_worker_scheduler`).
    WorkerScheduler,
    /// Receipt ingestion and reconciliation worker (`munio_worker_reconciler`).
    WorkerReconciler,
    /// Retention and garbage-collection worker (`munio_worker_retention`).
    WorkerRetention,
    /// Per-tenant logical backup exporter (`munio_worker_backup`, `SELECT` only).
    WorkerBackup,
    /// Read-only reporting and evidence export worker (`munio_readonly_reporting`, `SELECT` only).
    ReadonlyReporting,
    /// Pre-tenant-context authentication resolver role (`munio_resolver`, `SELECT` only).
    Resolver,
}

impl RuntimeRole {
    /// All seven tenant-scoped runtime roles governed by per-role RLS policy pairs.
    pub const TENANT_RUNTIME_ROLES: &'static [Self] = &[
        Self::App,
        Self::WorkerOutbox,
        Self::WorkerScheduler,
        Self::WorkerReconciler,
        Self::WorkerRetention,
        Self::WorkerBackup,
        Self::ReadonlyReporting,
    ];

    /// All registered runtime roles including the pre-context resolver role.
    pub const ALL: &'static [Self] = &[
        Self::App,
        Self::WorkerOutbox,
        Self::WorkerScheduler,
        Self::WorkerReconciler,
        Self::WorkerRetention,
        Self::WorkerBackup,
        Self::ReadonlyReporting,
        Self::Resolver,
    ];

    /// Canonical PostgreSQL role name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::App => "munio_app",
            Self::WorkerOutbox => "munio_worker_outbox",
            Self::WorkerScheduler => "munio_worker_scheduler",
            Self::WorkerReconciler => "munio_worker_reconciler",
            Self::WorkerRetention => "munio_worker_retention",
            Self::WorkerBackup => "munio_worker_backup",
            Self::ReadonlyReporting => "munio_readonly_reporting",
            Self::Resolver => "munio_resolver",
        }
    }

    /// Parse a canonical PostgreSQL runtime role name.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "munio_app" => Some(Self::App),
            "munio_worker_outbox" => Some(Self::WorkerOutbox),
            "munio_worker_scheduler" => Some(Self::WorkerScheduler),
            "munio_worker_reconciler" => Some(Self::WorkerReconciler),
            "munio_worker_retention" => Some(Self::WorkerRetention),
            "munio_worker_backup" => Some(Self::WorkerBackup),
            "munio_readonly_reporting" => Some(Self::ReadonlyReporting),
            "munio_resolver" => Some(Self::Resolver),
            _ => None,
        }
    }

    /// Returns `true` when this role is strictly read-only (`SELECT` only).
    #[must_use]
    pub const fn is_read_only(self) -> bool {
        matches!(
            self,
            Self::WorkerBackup | Self::ReadonlyReporting | Self::Resolver
        )
    }

    /// Returns `true` when this role operates inside tenant-scoped `TenantTx` transactions.
    #[must_use]
    pub const fn is_tenant_runtime_role(self) -> bool {
        !matches!(self, Self::Resolver)
    }

    /// Return the SQL query verifying authenticated connection identity, non-superuser /
    /// non-`BYPASSRLS` / non-DDL-escalation posture, and absence of audit-tampering privileges.
    #[must_use]
    pub const fn posture_check_sql() -> &'static str {
        "SELECT current_user::text, session_user::text, r.rolsuper, r.rolbypassrls, \
         pg_catalog.has_parameter_privilege(current_user, 'log_min_messages', 'SET'), \
         EXISTS (\
           SELECT 1 FROM pg_catalog.pg_proc p \
           WHERE p.proname = 'pg_stat_statements_reset' \
             AND pg_catalog.has_function_privilege(current_user, p.oid, 'EXECUTE')\
         ), \
         r.rolcreaterole, r.rolcreatedb, r.rolreplication, \
         pg_catalog.has_schema_privilege(current_user, 'munio', 'CREATE') \
         FROM pg_catalog.pg_roles r WHERE r.rolname = current_user"
    }

    /// Return the recursive SQL query listing every role (including transitive group memberships)
    /// held by `current_user`.
    #[must_use]
    pub const fn member_roles_check_sql() -> &'static str {
        "WITH RECURSIVE m(roleid) AS (\
           SELECT r.oid FROM pg_catalog.pg_roles r WHERE r.rolname = current_user \
           UNION \
           SELECT am.roleid FROM pg_catalog.pg_auth_members am JOIN m ON am.member = m.roleid\
         ) \
         SELECT r.rolname::text FROM pg_catalog.pg_roles r JOIN m ON m.roleid = r.oid"
    }

    /// Return the SQL query counting `munio` schema, relation, or routine ownership grants held
    /// directly or indirectly by `current_user` (must be `0` for every least-privileged runtime
    /// role).
    #[must_use]
    pub const fn ownership_check_sql() -> &'static str {
        "SELECT count(*)::text FROM (\
           SELECT n.nspowner AS owner_oid FROM pg_catalog.pg_namespace n WHERE n.nspname = 'munio' \
           UNION ALL \
           SELECT c.relowner AS owner_oid FROM pg_catalog.pg_class c \
           JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace \
           WHERE n.nspname = 'munio' \
           UNION ALL \
           SELECT p.proowner AS owner_oid FROM pg_catalog.pg_proc p \
           JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace \
           WHERE n.nspname = 'munio'\
         ) owned \
         WHERE pg_catalog.pg_has_role(current_user, owned.owner_oid, 'MEMBER')"
    }
}

/// SQL table-level privilege operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RoleOperation {
    /// Read rows.
    Select,
    /// Insert new rows.
    Insert,
    /// Update existing rows.
    Update,
    /// Delete rows.
    Delete,
}

impl RoleOperation {
    /// Canonical uppercase SQL keyword.
    #[must_use]
    pub const fn as_sql(self) -> &'static str {
        match self {
            Self::Select => "SELECT",
            Self::Insert => "INSERT",
            Self::Update => "UPDATE",
            Self::Delete => "DELETE",
        }
    }
}

/// Canonical core tables managed by `munio-store-pg`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CoreTable {
    /// Tenant directory table (`tenants`).
    Tenants,
    /// Append-only monotonic trust-floor checkpoints (`trust_floor_versions`).
    TrustFloorVersions,
    /// Per-tenant monotonic trust-floor head lock row (`trust_floor_heads`).
    TrustFloorHeads,
    /// Persistent per-tenant restore-admission execution fence state (`trust_floor_restore_fences`).
    TrustFloorRestoreFences,
    /// Transactional outbox events (`outbox_events`).
    OutboxEvents,
    /// Durable idempotency ledger (`idempotency_outcomes`).
    IdempotencyOutcomes,
    /// Per-tenant monotonic receipt sequence allocator (`receipt_sequences`).
    ReceiptSequences,
    /// Tenant-scoped durable execution/import receipts (`durable_receipts`).
    DurableReceipts,
}

impl CoreTable {
    /// All core tables in deterministic schema creation order.
    pub const ALL: &'static [Self] = &[
        Self::Tenants,
        Self::TrustFloorVersions,
        Self::TrustFloorHeads,
        Self::TrustFloorRestoreFences,
        Self::OutboxEvents,
        Self::IdempotencyOutcomes,
        Self::ReceiptSequences,
        Self::DurableReceipts,
    ];

    /// Canonical PostgreSQL table name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tenants => "tenants",
            Self::TrustFloorVersions => "trust_floor_versions",
            Self::TrustFloorHeads => "trust_floor_heads",
            Self::TrustFloorRestoreFences => "trust_floor_restore_fences",
            Self::OutboxEvents => "outbox_events",
            Self::IdempotencyOutcomes => "idempotency_outcomes",
            Self::ReceiptSequences => "receipt_sequences",
            Self::DurableReceipts => "durable_receipts",
        }
    }

    /// Parse a canonical core table name.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "tenants" => Some(Self::Tenants),
            "trust_floor_versions" => Some(Self::TrustFloorVersions),
            "trust_floor_heads" => Some(Self::TrustFloorHeads),
            "trust_floor_restore_fences" => Some(Self::TrustFloorRestoreFences),
            "outbox_events" => Some(Self::OutboxEvents),
            "idempotency_outcomes" => Some(Self::IdempotencyOutcomes),
            "receipt_sequences" => Some(Self::ReceiptSequences),
            "durable_receipts" => Some(Self::DurableReceipts),
            _ => None,
        }
    }
}

/// Returns whether `role` is normatively admitted to perform `op` on `table`.
///
/// Key invariants enforced by this matrix:
/// - `trust_floor_versions` is strictly append-only: NO runtime role may `UPDATE` or `DELETE`.
/// - `durable_receipts` is append-only under retention hold: NO runtime role may `UPDATE`, and
///   `munio_worker_retention` may NEVER delete `trust_floor_versions` or `durable_receipts`.
/// - `munio_worker_backup`, `munio_readonly_reporting`, and `munio_resolver` are strictly
///   `SELECT`-only.
/// - `munio_resolver` may ONLY read `tenants` (never operational tables).
#[must_use]
pub const fn is_role_operation_admitted(
    role: RuntimeRole,
    table: CoreTable,
    op: RoleOperation,
) -> bool {
    match (role, table, op) {
        // munio_app: full CRUD on tenants; append/read on trust_floor_versions & durable_receipts;
        // append/read on outbox_events and idempotency_outcomes; read/upsert on trust_floor_heads,
        // trust_floor_restore_fences, and receipt_sequences.
        (RuntimeRole::App, CoreTable::Tenants, _) => true,
        (
            RuntimeRole::App,
            CoreTable::TrustFloorVersions
            | CoreTable::DurableReceipts
            | CoreTable::OutboxEvents
            | CoreTable::IdempotencyOutcomes,
            RoleOperation::Select | RoleOperation::Insert,
        )
        | (
            RuntimeRole::App,
            CoreTable::TrustFloorHeads
            | CoreTable::TrustFloorRestoreFences
            | CoreTable::ReceiptSequences,
            RoleOperation::Select | RoleOperation::Insert | RoleOperation::Update,
        ) => true,
        // munio_worker_outbox: SELECT + UPDATE delivery state on outbox_events; SELECT + INSERT on
        // idempotency_outcomes.
        (
            RuntimeRole::WorkerOutbox,
            CoreTable::OutboxEvents,
            RoleOperation::Select | RoleOperation::Update,
        )
        | (
            RuntimeRole::WorkerOutbox,
            CoreTable::IdempotencyOutcomes,
            RoleOperation::Select | RoleOperation::Insert,
        ) => true,
        // munio_worker_scheduler: read-only on core foundation tables (writes campaign/lease tables).
        (
            RuntimeRole::WorkerScheduler,
            CoreTable::Tenants | CoreTable::TrustFloorVersions | CoreTable::OutboxEvents,
            RoleOperation::Select,
        ) => true,
        // munio_worker_reconciler: SELECT + INSERT on durable_receipts; SELECT + INSERT + UPDATE
        // on receipt_sequences; SELECT on trust_floor_versions.
        (
            RuntimeRole::WorkerReconciler,
            CoreTable::DurableReceipts,
            RoleOperation::Select | RoleOperation::Insert,
        )
        | (
            RuntimeRole::WorkerReconciler,
            CoreTable::ReceiptSequences,
            RoleOperation::Select | RoleOperation::Insert | RoleOperation::Update,
        )
        | (RuntimeRole::WorkerReconciler, CoreTable::TrustFloorVersions, RoleOperation::Select) => {
            true
        }
        // munio_worker_retention: SELECT + DELETE on retention-admitted tables (`outbox_events`,
        // `idempotency_outcomes`), NEVER `trust_floor_versions` or `durable_receipts`.
        (
            RuntimeRole::WorkerRetention,
            CoreTable::OutboxEvents | CoreTable::IdempotencyOutcomes,
            RoleOperation::Select | RoleOperation::Delete,
        ) => true,
        // munio_worker_backup and munio_readonly_reporting: SELECT only across all core tables.
        (RuntimeRole::WorkerBackup | RuntimeRole::ReadonlyReporting, _, RoleOperation::Select) => {
            true
        }
        // munio_resolver: SELECT only on tenants directory.
        (RuntimeRole::Resolver, CoreTable::Tenants, RoleOperation::Select) => true,
        _ => false,
    }
}

/// Return all admitted operations for `(role, table)` in canonical SQL order.
#[must_use]
pub fn admitted_operations(role: RuntimeRole, table: CoreTable) -> Vec<RoleOperation> {
    let mut ops = Vec::new();
    for op in [
        RoleOperation::Select,
        RoleOperation::Insert,
        RoleOperation::Update,
        RoleOperation::Delete,
    ] {
        if is_role_operation_admitted(role, table, op) {
            ops.push(op);
        }
    }
    ops
}

/// Observed PostgreSQL session identity and privilege posture queried on connection setup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RolePosture {
    /// Result of `current_user`.
    pub current_user: String,
    /// Result of `session_user`.
    pub session_user: String,
    /// Whether `pg_roles.rolsuper` is set.
    pub is_superuser: bool,
    /// Whether `pg_roles.rolbypassrls` is set.
    pub bypass_rls: bool,
    /// Whether the role holds `SET` privilege on `log_min_messages`.
    pub can_set_log_min_messages: bool,
    /// Whether the role can execute `pg_stat_statements_reset()`.
    pub can_reset_pg_stat_statements: bool,
    /// Whether `pg_roles.rolcreaterole` is set.
    pub can_create_role: bool,
    /// Whether `pg_roles.rolcreatedb` is set.
    pub can_create_db: bool,
    /// Whether `pg_roles.rolreplication` is set.
    pub can_replicate: bool,
    /// Whether the role holds `CREATE` privilege on the `munio` schema.
    pub can_create_in_munio_schema: bool,
    /// Roles of which this connection is a member (strict allowlist: only itself).
    pub member_roles: BTreeSet<String>,
    /// Whether this connection directly or transitively owns the `munio` schema, any relation, or
    /// any routine within it.
    pub owns_munio_objects: bool,
}

/// Verify that `posture` satisfies every security invariant for `expected_role`:
/// - `current_user == expected_role.as_str()`
/// - `session_user == expected_role.as_str()` (prevents `SET ROLE` or `munio_app` substitution)
/// - `is_superuser == false`, `bypass_rls == false`, `can_create_role == false`,
///   `can_create_db == false`, `can_replicate == false`
/// - `can_set_log_min_messages == false` (prevents silencing per-statement guard logs)
/// - `can_reset_pg_stat_statements == false` (prevents clearing shape allowlist evidence)
/// - `can_create_in_munio_schema == false` (prevents creating shadow objects/functions in `munio`)
/// - `owns_munio_objects == false` (runtime roles never own schema, tables, or functions)
/// - `member_roles` follows a strict allowlist containing ONLY `expected_role` itself (rejects
///   all transitive memberships including `pg_read_all_data`, `pg_write_server_files`,
///   `pg_signal_backend`, `pg_maintain`, `pg_create_subscription`, other Munio roles, or custom
///   group roles).
///
/// # Errors
///
/// Returns [`PgStoreError::RolePostureViolation`] on any violation.
pub fn verify_role_posture(
    expected_role: RuntimeRole,
    posture: &RolePosture,
) -> Result<(), PgStoreError> {
    let expected = expected_role.as_str();
    if posture.current_user != expected {
        return Err(PgStoreError::RolePostureViolation {
            expected_role,
            reason: format!(
                "current_user `{}` does not match expected `{expected}`",
                posture.current_user
            ),
        });
    }
    if posture.session_user != expected {
        return Err(PgStoreError::RolePostureViolation {
            expected_role,
            reason: format!(
                "session_user `{}` does not match expected `{expected}`",
                posture.session_user
            ),
        });
    }
    if posture.is_superuser {
        return Err(PgStoreError::RolePostureViolation {
            expected_role,
            reason: "runtime role must not be superuser (rolsuper=true)".to_owned(),
        });
    }
    if posture.bypass_rls {
        return Err(PgStoreError::RolePostureViolation {
            expected_role,
            reason: "runtime role must not bypass RLS (rolbypassrls=true)".to_owned(),
        });
    }
    if posture.can_set_log_min_messages {
        return Err(PgStoreError::RolePostureViolation {
            expected_role,
            reason: "runtime role must not hold SET privilege on log_min_messages".to_owned(),
        });
    }
    if posture.can_reset_pg_stat_statements {
        return Err(PgStoreError::RolePostureViolation {
            expected_role,
            reason: "runtime role must not execute pg_stat_statements_reset()".to_owned(),
        });
    }
    if posture.can_create_role {
        return Err(PgStoreError::RolePostureViolation {
            expected_role,
            reason: "runtime role must not hold CREATEROLE (rolcreaterole=true)".to_owned(),
        });
    }
    if posture.can_create_db {
        return Err(PgStoreError::RolePostureViolation {
            expected_role,
            reason: "runtime role must not hold CREATEDB (rolcreatedb=true)".to_owned(),
        });
    }
    if posture.can_replicate {
        return Err(PgStoreError::RolePostureViolation {
            expected_role,
            reason: "runtime role must not hold REPLICATION (rolreplication=true)".to_owned(),
        });
    }
    if posture.can_create_in_munio_schema {
        return Err(PgStoreError::RolePostureViolation {
            expected_role,
            reason: "runtime role must not hold CREATE privilege on schema munio".to_owned(),
        });
    }
    if posture.owns_munio_objects {
        return Err(PgStoreError::RolePostureViolation {
            expected_role,
            reason: "runtime role must not own munio schema, tables, or routines".to_owned(),
        });
    }
    for member in &posture.member_roles {
        if member != expected {
            return Err(PgStoreError::RolePostureViolation {
                expected_role,
                reason: format!("forbidden role membership `{member}`"),
            });
        }
    }
    Ok(())
}

pub(crate) fn parse_pg_bool(raw: &str, field: &str) -> Result<bool, PgStoreError> {
    match raw {
        "t" | "true" | "TRUE" | "1" => Ok(true),
        "f" | "false" | "FALSE" | "0" => Ok(false),
        _ => Err(PgStoreError::WireProtocol(format!(
            "invalid boolean value for posture column `{field}`"
        ))),
    }
}

/// Type-level proof that a PostgreSQL connection has passed server version floor enforcement,
/// statement-pooling refusal probing, and live [`verify_role_posture`] checks (including
/// transitive `pg_auth_members` membership and schema/table ownership checks) for a specific
/// [`RuntimeRole`].
///
/// Only constructible via [`Self::establish`], making unverified runtime connections
/// unrepresentable for [`crate::tenant_tx::TenantTx`] and all PostgreSQL stores.
pub struct VerifiedRoleConnection<C: PgConnection> {
    conn: C,
    role: RuntimeRole,
}

impl<C: PgConnection> VerifiedRoleConnection<C> {
    /// Verify `conn` against the PostgreSQL security floor, pooling-mode probe, and live
    /// [`RuntimeRole`] posture/membership/ownership queries.
    ///
    /// On any failure, `conn` is marked poisoned before returning the error.
    ///
    /// # Errors
    ///
    /// Returns [`PgStoreError::ConnectionPoisoned`], [`PgStoreError::UnsupportedServerVersion`],
    /// [`PgStoreError::StatementPoolingRefused`], [`PgStoreError::RolePostureViolation`],
    /// [`PgStoreError::WireProtocol`], [`PgStoreError::TransportIo`], or
    /// [`PgStoreError::ServerError`].
    pub fn establish(mut conn: C, expected_role: RuntimeRole) -> Result<Self, PgStoreError> {
        if conn.health() == ConnectionHealth::Poisoned {
            return Err(PgStoreError::ConnectionPoisoned);
        }
        if conn.transaction_status() != PgTransactionStatus::Idle {
            conn.mark_poisoned();
            return Err(PgStoreError::WireProtocol(
                "connection must be Idle before role posture verification".to_owned(),
            ));
        }
        let Some(version) = conn.server_version() else {
            conn.mark_poisoned();
            return Err(PgStoreError::WireProtocol(
                "missing PostgreSQL server_version on connection".to_owned(),
            ));
        };
        if let Err(err) = enforce_postgres_version_floor(version) {
            conn.mark_poisoned();
            return Err(err);
        }

        match probe_connection_pooling(&mut conn) {
            Ok(PgBouncerMode::TransactionOrSession) => {}
            Ok(PgBouncerMode::StatementPooling) => {
                conn.mark_poisoned();
                return Err(PgStoreError::StatementPoolingRefused);
            }
            Err(err) => {
                conn.mark_poisoned();
                return Err(err);
            }
        }

        let posture_res = match conn.query_simple(RuntimeRole::posture_check_sql()) {
            Ok(res) => res,
            Err(err) => {
                conn.mark_poisoned();
                return Err(err);
            }
        };
        let Some(row) = posture_res.rows.first() else {
            conn.mark_poisoned();
            return Err(PgStoreError::WireProtocol(
                "role posture query returned no rows".to_owned(),
            ));
        };
        let current_user = match row.get_str(0) {
            Ok(v) => v.to_owned(),
            Err(err) => {
                conn.mark_poisoned();
                return Err(err);
            }
        };
        let session_user = match row.get_str(1) {
            Ok(v) => v.to_owned(),
            Err(err) => {
                conn.mark_poisoned();
                return Err(err);
            }
        };
        let is_superuser = match row.get_str(2).and_then(|v| parse_pg_bool(v, "rolsuper")) {
            Ok(v) => v,
            Err(err) => {
                conn.mark_poisoned();
                return Err(err);
            }
        };
        let bypass_rls = match row
            .get_str(3)
            .and_then(|v| parse_pg_bool(v, "rolbypassrls"))
        {
            Ok(v) => v,
            Err(err) => {
                conn.mark_poisoned();
                return Err(err);
            }
        };
        let can_set_log_min_messages = match row
            .get_str(4)
            .and_then(|v| parse_pg_bool(v, "log_min_messages"))
        {
            Ok(v) => v,
            Err(err) => {
                conn.mark_poisoned();
                return Err(err);
            }
        };
        let can_reset_pg_stat_statements = match row
            .get_str(5)
            .and_then(|v| parse_pg_bool(v, "pg_stat_statements_reset"))
        {
            Ok(v) => v,
            Err(err) => {
                conn.mark_poisoned();
                return Err(err);
            }
        };
        let can_create_role = match row
            .get_str(6)
            .and_then(|v| parse_pg_bool(v, "rolcreaterole"))
        {
            Ok(v) => v,
            Err(err) => {
                conn.mark_poisoned();
                return Err(err);
            }
        };
        let can_create_db = match row.get_str(7).and_then(|v| parse_pg_bool(v, "rolcreatedb")) {
            Ok(v) => v,
            Err(err) => {
                conn.mark_poisoned();
                return Err(err);
            }
        };
        let can_replicate = match row
            .get_str(8)
            .and_then(|v| parse_pg_bool(v, "rolreplication"))
        {
            Ok(v) => v,
            Err(err) => {
                conn.mark_poisoned();
                return Err(err);
            }
        };
        let can_create_in_munio_schema = match row
            .get_str(9)
            .and_then(|v| parse_pg_bool(v, "munio_schema_create"))
        {
            Ok(v) => v,
            Err(err) => {
                conn.mark_poisoned();
                return Err(err);
            }
        };

        let members_res = match conn.query_simple(RuntimeRole::member_roles_check_sql()) {
            Ok(res) => res,
            Err(err) => {
                conn.mark_poisoned();
                return Err(err);
            }
        };
        let mut member_roles = BTreeSet::new();
        for mrow in &members_res.rows {
            match mrow.get_str(0) {
                Ok(name) if !name.is_empty() => {
                    member_roles.insert(name.to_owned());
                }
                Ok(_) => {
                    conn.mark_poisoned();
                    return Err(PgStoreError::WireProtocol(
                        "member_roles_check_sql returned empty role name".to_owned(),
                    ));
                }
                Err(err) => {
                    conn.mark_poisoned();
                    return Err(err);
                }
            }
        }

        let owner_res = match conn.query_simple(RuntimeRole::ownership_check_sql()) {
            Ok(res) => res,
            Err(err) => {
                conn.mark_poisoned();
                return Err(err);
            }
        };
        let Some(owner_row) = owner_res.rows.first() else {
            conn.mark_poisoned();
            return Err(PgStoreError::WireProtocol(
                "ownership_check_sql returned no rows".to_owned(),
            ));
        };
        let owned_count = match owner_row.get_u64(0) {
            Ok(n) => n,
            Err(err) => {
                conn.mark_poisoned();
                return Err(err);
            }
        };

        let posture = RolePosture {
            current_user,
            session_user,
            is_superuser,
            bypass_rls,
            can_set_log_min_messages,
            can_reset_pg_stat_statements,
            can_create_role,
            can_create_db,
            can_replicate,
            can_create_in_munio_schema,
            member_roles,
            owns_munio_objects: owned_count > 0,
        };
        if let Err(err) = verify_role_posture(expected_role, &posture) {
            conn.mark_poisoned();
            return Err(err);
        }
        if conn.transaction_status() != PgTransactionStatus::Idle {
            conn.mark_poisoned();
            return Err(PgStoreError::WireProtocol(
                "connection must return to Idle after role posture verification".to_owned(),
            ));
        }

        Ok(Self {
            conn,
            role: expected_role,
        })
    }

    /// Authenticated and verified [`RuntimeRole`] bound to this connection.
    #[must_use]
    pub const fn role(&self) -> RuntimeRole {
        self.role
    }

    /// Read-only view of the underlying connection for diagnostics and test inspection.
    #[must_use]
    pub const fn connection(&self) -> &C {
        &self.conn
    }

    /// Current health state of the underlying connection.
    #[must_use]
    pub fn health(&self) -> ConnectionHealth {
        self.conn.health()
    }

    /// Last PostgreSQL `ReadyForQuery` transaction status observed on this connection.
    #[must_use]
    pub fn transaction_status(&self) -> PgTransactionStatus {
        self.conn.transaction_status()
    }

    /// PostgreSQL backend process ID for guard-journal correlation.
    #[must_use]
    pub fn backend_pid(&self) -> u32 {
        self.conn.backend_pid()
    }

    /// Negotiated PostgreSQL server version.
    #[must_use]
    pub fn server_version(&self) -> Option<PgServerVersion> {
        self.conn.server_version()
    }

    /// Crate-internal mutable access used exclusively by [`crate::tenant_tx::TenantTx`] and
    /// live catalog verification.
    pub(crate) fn conn_mut(&mut self) -> &mut C {
        &mut self.conn
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn healthy_posture(role: RuntimeRole) -> RolePosture {
        RolePosture {
            current_user: role.as_str().to_owned(),
            session_user: role.as_str().to_owned(),
            is_superuser: false,
            bypass_rls: false,
            can_set_log_min_messages: false,
            can_reset_pg_stat_statements: false,
            can_create_role: false,
            can_create_db: false,
            can_replicate: false,
            can_create_in_munio_schema: false,
            member_roles: BTreeSet::from([role.as_str().to_owned()]),
            owns_munio_objects: false,
        }
    }

    #[test]
    fn runtime_role_register_roundtrips_and_enforces_privilege_matrix() {
        assert_eq!(RuntimeRole::TENANT_RUNTIME_ROLES.len(), 7);
        assert_eq!(RuntimeRole::ALL.len(), 8);
        for &role in RuntimeRole::ALL {
            assert_eq!(RuntimeRole::parse(role.as_str()), Some(role));
            assert_eq!(role.is_tenant_runtime_role(), role != RuntimeRole::Resolver);
            assert!(verify_role_posture(role, &healthy_posture(role)).is_ok());
        }
        assert_eq!(RuntimeRole::parse("postgres"), None);
        assert!(RuntimeRole::posture_check_sql().contains("rolbypassrls"));

        // Read-only roles must NEVER hold INSERT, UPDATE, or DELETE on any table.
        for &role in &[
            RuntimeRole::WorkerBackup,
            RuntimeRole::ReadonlyReporting,
            RuntimeRole::Resolver,
        ] {
            assert!(role.is_read_only());
            for &table in CoreTable::ALL {
                let expect_select = role != RuntimeRole::Resolver || table == CoreTable::Tenants;
                assert_eq!(
                    is_role_operation_admitted(role, table, RoleOperation::Select),
                    expect_select
                );
                assert!(!is_role_operation_admitted(
                    role,
                    table,
                    RoleOperation::Insert
                ));
                assert!(!is_role_operation_admitted(
                    role,
                    table,
                    RoleOperation::Update
                ));
                assert!(!is_role_operation_admitted(
                    role,
                    table,
                    RoleOperation::Delete
                ));
            }
        }
        for &role in &[
            RuntimeRole::App,
            RuntimeRole::WorkerOutbox,
            RuntimeRole::WorkerScheduler,
            RuntimeRole::WorkerReconciler,
            RuntimeRole::WorkerRetention,
        ] {
            assert!(!role.is_read_only());
        }

        // trust_floor_versions is strictly append-only across ALL roles.
        for &role in RuntimeRole::ALL {
            assert!(!is_role_operation_admitted(
                role,
                CoreTable::TrustFloorVersions,
                RoleOperation::Update
            ));
            assert!(!is_role_operation_admitted(
                role,
                CoreTable::TrustFloorVersions,
                RoleOperation::Delete
            ));
        }

        // Retention worker NEVER deletes trust_floor_versions or durable_receipts.
        assert!(!is_role_operation_admitted(
            RuntimeRole::WorkerRetention,
            CoreTable::TrustFloorVersions,
            RoleOperation::Delete
        ));
        assert!(!is_role_operation_admitted(
            RuntimeRole::WorkerRetention,
            CoreTable::DurableReceipts,
            RoleOperation::Delete
        ));
        assert!(is_role_operation_admitted(
            RuntimeRole::WorkerRetention,
            CoreTable::OutboxEvents,
            RoleOperation::Delete
        ));
        assert!(is_role_operation_admitted(
            RuntimeRole::WorkerRetention,
            CoreTable::IdempotencyOutcomes,
            RoleOperation::Delete
        ));

        // Resolver ONLY reads tenants.
        assert_eq!(
            admitted_operations(RuntimeRole::Resolver, CoreTable::Tenants),
            vec![RoleOperation::Select]
        );
        assert!(admitted_operations(RuntimeRole::Resolver, CoreTable::DurableReceipts).is_empty());

        // App full CRUD on tenants, append-only on floors/receipts/outbox/idempotency.
        assert_eq!(
            admitted_operations(RuntimeRole::App, CoreTable::Tenants),
            vec![
                RoleOperation::Select,
                RoleOperation::Insert,
                RoleOperation::Update,
                RoleOperation::Delete
            ]
        );
        assert_eq!(
            admitted_operations(RuntimeRole::App, CoreTable::TrustFloorVersions),
            vec![RoleOperation::Select, RoleOperation::Insert]
        );
        assert_eq!(
            admitted_operations(RuntimeRole::WorkerOutbox, CoreTable::OutboxEvents),
            vec![RoleOperation::Select, RoleOperation::Update]
        );
        assert_eq!(
            admitted_operations(RuntimeRole::WorkerOutbox, CoreTable::IdempotencyOutcomes),
            vec![RoleOperation::Select, RoleOperation::Insert]
        );
        assert_eq!(
            admitted_operations(RuntimeRole::WorkerScheduler, CoreTable::OutboxEvents),
            vec![RoleOperation::Select]
        );
        assert_eq!(
            admitted_operations(RuntimeRole::WorkerReconciler, CoreTable::DurableReceipts),
            vec![RoleOperation::Select, RoleOperation::Insert]
        );
        assert_eq!(
            admitted_operations(RuntimeRole::WorkerReconciler, CoreTable::TrustFloorVersions),
            vec![RoleOperation::Select]
        );
        assert_eq!(RoleOperation::Select.as_sql(), "SELECT");
        assert_eq!(RoleOperation::Insert.as_sql(), "INSERT");
        assert_eq!(RoleOperation::Update.as_sql(), "UPDATE");
        assert_eq!(RoleOperation::Delete.as_sql(), "DELETE");
        assert_eq!(CoreTable::Tenants.as_str(), "tenants");
        assert_eq!(
            CoreTable::TrustFloorVersions.as_str(),
            "trust_floor_versions"
        );
        assert_eq!(CoreTable::TrustFloorHeads.as_str(), "trust_floor_heads");
        assert_eq!(
            CoreTable::parse("trust_floor_heads"),
            Some(CoreTable::TrustFloorHeads)
        );
        assert_eq!(
            admitted_operations(RuntimeRole::App, CoreTable::TrustFloorHeads),
            vec![
                RoleOperation::Select,
                RoleOperation::Insert,
                RoleOperation::Update
            ]
        );
        assert!(
            admitted_operations(RuntimeRole::WorkerRetention, CoreTable::TrustFloorHeads)
                .is_empty()
        );
        assert_eq!(
            CoreTable::TrustFloorRestoreFences.as_str(),
            "trust_floor_restore_fences"
        );
        assert_eq!(
            admitted_operations(RuntimeRole::App, CoreTable::TrustFloorRestoreFences),
            vec![
                RoleOperation::Select,
                RoleOperation::Insert,
                RoleOperation::Update
            ]
        );
        assert!(
            admitted_operations(
                RuntimeRole::WorkerRetention,
                CoreTable::TrustFloorRestoreFences
            )
            .is_empty()
        );
        assert_eq!(CoreTable::ReceiptSequences.as_str(), "receipt_sequences");
        assert_eq!(
            CoreTable::parse("receipt_sequences"),
            Some(CoreTable::ReceiptSequences)
        );
        assert_eq!(
            admitted_operations(RuntimeRole::App, CoreTable::ReceiptSequences),
            vec![
                RoleOperation::Select,
                RoleOperation::Insert,
                RoleOperation::Update
            ]
        );
        assert_eq!(
            admitted_operations(RuntimeRole::WorkerReconciler, CoreTable::ReceiptSequences),
            vec![
                RoleOperation::Select,
                RoleOperation::Insert,
                RoleOperation::Update
            ]
        );
        assert!(
            admitted_operations(RuntimeRole::WorkerRetention, CoreTable::ReceiptSequences)
                .is_empty()
        );
        assert!(RuntimeRole::member_roles_check_sql().contains("pg_auth_members"));
        assert!(RuntimeRole::ownership_check_sql().contains("pg_has_role"));
        assert_eq!(CoreTable::OutboxEvents.as_str(), "outbox_events");
        assert_eq!(
            CoreTable::IdempotencyOutcomes.as_str(),
            "idempotency_outcomes"
        );
        assert_eq!(CoreTable::DurableReceipts.as_str(), "durable_receipts");
    }

    #[test]
    fn role_posture_verification_rejects_substitution_escalation_and_audit_tampering() {
        // Substituting munio_app for worker_outbox fails closed.
        let app_for_worker = healthy_posture(RuntimeRole::App);
        assert!(matches!(
            verify_role_posture(RuntimeRole::WorkerOutbox, &app_for_worker),
            Err(PgStoreError::RolePostureViolation { .. })
        ));

        // SET ROLE mismatch (session_user != expected).
        let mut set_role = healthy_posture(RuntimeRole::WorkerOutbox);
        set_role.session_user = "munio_app".to_owned();
        assert!(matches!(
            verify_role_posture(RuntimeRole::WorkerOutbox, &set_role),
            Err(PgStoreError::RolePostureViolation { .. })
        ));

        // Superuser rejected.
        let mut superuser = healthy_posture(RuntimeRole::App);
        superuser.is_superuser = true;
        assert!(matches!(
            verify_role_posture(RuntimeRole::App, &superuser),
            Err(PgStoreError::RolePostureViolation { .. })
        ));

        // BYPASSRLS rejected.
        let mut bypass = healthy_posture(RuntimeRole::App);
        bypass.bypass_rls = true;
        assert!(matches!(
            verify_role_posture(RuntimeRole::App, &bypass),
            Err(PgStoreError::RolePostureViolation { .. })
        ));

        // SET log_min_messages privilege rejected.
        let mut log_priv = healthy_posture(RuntimeRole::App);
        log_priv.can_set_log_min_messages = true;
        assert!(matches!(
            verify_role_posture(RuntimeRole::App, &log_priv),
            Err(PgStoreError::RolePostureViolation { .. })
        ));

        // pg_stat_statements_reset privilege rejected.
        let mut reset_priv = healthy_posture(RuntimeRole::App);
        reset_priv.can_reset_pg_stat_statements = true;
        assert!(matches!(
            verify_role_posture(RuntimeRole::App, &reset_priv),
            Err(PgStoreError::RolePostureViolation { .. })
        ));

        // CREATEROLE, CREATEDB, REPLICATION, and schema CREATE privileges rejected.
        let mut createrole = healthy_posture(RuntimeRole::App);
        createrole.can_create_role = true;
        assert!(matches!(
            verify_role_posture(RuntimeRole::App, &createrole),
            Err(PgStoreError::RolePostureViolation { .. })
        ));
        let mut createdb = healthy_posture(RuntimeRole::App);
        createdb.can_create_db = true;
        assert!(matches!(
            verify_role_posture(RuntimeRole::App, &createdb),
            Err(PgStoreError::RolePostureViolation { .. })
        ));
        let mut replication = healthy_posture(RuntimeRole::App);
        replication.can_replicate = true;
        assert!(matches!(
            verify_role_posture(RuntimeRole::App, &replication),
            Err(PgStoreError::RolePostureViolation { .. })
        ));
        let mut schema_create = healthy_posture(RuntimeRole::App);
        schema_create.can_create_in_munio_schema = true;
        assert!(matches!(
            verify_role_posture(RuntimeRole::App, &schema_create),
            Err(PgStoreError::RolePostureViolation { .. })
        ));

        // Strict self-only allowlist rejects ALL non-self memberships (built-in privileged roles,
        // other Munio roles, or arbitrary group roles).
        for forbidden in [
            "munio_worker_outbox",
            "pg_read_all_data",
            "pg_write_all_data",
            "pg_execute_server_program",
            "pg_write_server_files",
            "pg_read_server_files",
            "pg_signal_backend",
            "pg_maintain",
            "pg_create_subscription",
            "pg_monitor",
            "pg_read_all_stats",
            "rds_superuser",
            "munio_connection_pool",
        ] {
            let mut bad_member = healthy_posture(RuntimeRole::App);
            bad_member.member_roles.insert(forbidden.to_owned());
            assert!(
                matches!(
                    verify_role_posture(RuntimeRole::App, &bad_member),
                    Err(PgStoreError::RolePostureViolation { .. })
                ),
                "expected `{forbidden}` membership to be rejected"
            );
        }

        // Schema/table/routine ownership rejected.
        let mut owner = healthy_posture(RuntimeRole::App);
        owner.owns_munio_objects = true;
        assert!(matches!(
            verify_role_posture(RuntimeRole::App, &owner),
            Err(PgStoreError::RolePostureViolation { .. })
        ));
    }

    struct PostureStubConn {
        health: ConnectionHealth,
        tx_status: PgTransactionStatus,
        tx_status_after_last: Option<PgTransactionStatus>,
        version: Option<PgServerVersion>,
        responses: Vec<Result<crate::wire::QueryResult, PgStoreError>>,
    }

    impl PostureStubConn {
        fn healthy_for(role: RuntimeRole) -> Self {
            use crate::wire::{PgRow, QueryResult};
            let ok = QueryResult::default();
            Self {
                health: ConnectionHealth::Healthy,
                tx_status: PgTransactionStatus::Idle,
                tx_status_after_last: None,
                version: Some(PgServerVersion {
                    major: 17,
                    minor: 12,
                    is_prerelease: false,
                }),
                responses: vec![
                    // probe_connection_pooling: BEGIN, SELECT (pid, virtualxid) x2, ROLLBACK
                    Ok(ok.clone()),
                    Ok(QueryResult {
                        rows: vec![PgRow::new(vec![
                            Some("1024".to_owned()),
                            Some("3/42".to_owned()),
                        ])],
                        command_tag: "SELECT 1".to_owned(),
                    }),
                    Ok(QueryResult {
                        rows: vec![PgRow::new(vec![
                            Some("1024".to_owned()),
                            Some("3/42".to_owned()),
                        ])],
                        command_tag: "SELECT 1".to_owned(),
                    }),
                    Ok(ok),
                    // posture_check_sql
                    Ok(QueryResult {
                        rows: vec![PgRow::new(vec![
                            Some(role.as_str().to_owned()),
                            Some(role.as_str().to_owned()),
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
                    }),
                    // member_roles_check_sql
                    Ok(QueryResult {
                        rows: vec![PgRow::new(vec![Some(role.as_str().to_owned())])],
                        command_tag: "SELECT 1".to_owned(),
                    }),
                    // ownership_check_sql
                    Ok(QueryResult {
                        rows: vec![PgRow::new(vec![Some("0".to_owned())])],
                        command_tag: "SELECT 1".to_owned(),
                    }),
                ],
            }
        }
    }

    impl PgConnection for PostureStubConn {
        fn health(&self) -> ConnectionHealth {
            self.health
        }

        fn transaction_status(&self) -> PgTransactionStatus {
            self.tx_status
        }

        fn mark_poisoned(&mut self) {
            self.health = ConnectionHealth::Poisoned;
        }

        fn query_simple(&mut self, _sql: &str) -> Result<crate::wire::QueryResult, PgStoreError> {
            if self.health == ConnectionHealth::Poisoned {
                return Err(PgStoreError::ConnectionPoisoned);
            }
            if self.responses.is_empty() {
                return Ok(crate::wire::QueryResult::default());
            }
            let res = self.responses.remove(0);
            if self.responses.is_empty()
                && let Some(after) = self.tx_status_after_last
            {
                self.tx_status = after;
            }
            res
        }

        fn query_params(
            &mut self,
            _sql: &str,
            _params: &[Option<&str>],
        ) -> Result<crate::wire::QueryResult, PgStoreError> {
            self.query_simple("")
        }

        fn backend_pid(&self) -> u32 {
            1024
        }

        fn server_version(&self) -> Option<PgServerVersion> {
            self.version
        }
    }

    #[test]
    fn verified_role_connection_establish_enforces_version_pooling_posture_and_ownership()
    -> Result<(), PgStoreError> {
        let verified = VerifiedRoleConnection::establish(
            PostureStubConn::healthy_for(RuntimeRole::App),
            RuntimeRole::App,
        )?;
        assert_eq!(verified.role(), RuntimeRole::App);
        assert_eq!(verified.health(), ConnectionHealth::Healthy);
        assert_eq!(verified.transaction_status(), PgTransactionStatus::Idle);
        assert_eq!(verified.backend_pid(), 1024);
        assert_eq!(verified.server_version().map(|v| v.major), Some(17));
        assert_eq!(verified.connection().backend_pid(), 1024);

        // Non-Idle connection before or after posture queries fails closed.
        let mut in_tx = PostureStubConn::healthy_for(RuntimeRole::App);
        in_tx.tx_status = PgTransactionStatus::InTransaction;
        assert!(matches!(
            VerifiedRoleConnection::establish(in_tx, RuntimeRole::App),
            Err(PgStoreError::WireProtocol(_))
        ));
        let mut left_failed = PostureStubConn::healthy_for(RuntimeRole::App);
        left_failed.tx_status_after_last = Some(PgTransactionStatus::FailedTransaction);
        assert!(matches!(
            VerifiedRoleConnection::establish(left_failed, RuntimeRole::App),
            Err(PgStoreError::WireProtocol(_))
        ));

        // Missing server version -> WireProtocol.
        let mut no_ver = PostureStubConn::healthy_for(RuntimeRole::App);
        no_ver.version = None;
        assert!(matches!(
            VerifiedRoleConnection::establish(no_ver, RuntimeRole::App),
            Err(PgStoreError::WireProtocol(_))
        ));

        // Unsupported version -> UnsupportedServerVersion.
        let mut old_ver = PostureStubConn::healthy_for(RuntimeRole::App);
        old_ver.version = Some(PgServerVersion {
            major: 15,
            minor: 19,
            is_prerelease: false,
        });
        assert!(matches!(
            VerifiedRoleConnection::establish(old_ver, RuntimeRole::App),
            Err(PgStoreError::UnsupportedServerVersion { .. })
        ));

        // Already poisoned -> ConnectionPoisoned.
        let mut poisoned = PostureStubConn::healthy_for(RuntimeRole::App);
        poisoned.mark_poisoned();
        assert!(matches!(
            VerifiedRoleConnection::establish(poisoned, RuntimeRole::App),
            Err(PgStoreError::ConnectionPoisoned)
        ));

        // Statement pooling -> StatementPoolingRefused.
        let mut stmt_pool = PostureStubConn::healthy_for(RuntimeRole::App);
        stmt_pool.responses[2] = Ok(crate::wire::QueryResult {
            rows: vec![crate::wire::PgRow::new(vec![
                Some("1025".to_owned()),
                Some("43".to_owned()),
            ])],
            command_tag: "SELECT 1".to_owned(),
        });
        assert!(matches!(
            VerifiedRoleConnection::establish(stmt_pool, RuntimeRole::App),
            Err(PgStoreError::StatementPoolingRefused)
        ));

        // Wrong role posture -> RolePostureViolation.
        let wrong_role = PostureStubConn::healthy_for(RuntimeRole::App);
        assert!(matches!(
            VerifiedRoleConnection::establish(wrong_role, RuntimeRole::WorkerOutbox),
            Err(PgStoreError::RolePostureViolation { .. })
        ));

        // Owned munio objects -> RolePostureViolation.
        let mut owned = PostureStubConn::healthy_for(RuntimeRole::App);
        owned.responses[6] = Ok(crate::wire::QueryResult {
            rows: vec![crate::wire::PgRow::new(vec![Some("1".to_owned())])],
            command_tag: "SELECT 1".to_owned(),
        });
        assert!(matches!(
            VerifiedRoleConnection::establish(owned, RuntimeRole::App),
            Err(PgStoreError::RolePostureViolation { .. })
        ));

        // Invalid bool parsing rejected without echoing raw cell contents.
        assert!(parse_pg_bool("true", "f")?);
        assert!(!parse_pg_bool("FALSE", "f")?);
        let bool_err = parse_pg_bool("secret-token-xyz", "f");
        assert!(matches!(
            bool_err,
            Err(PgStoreError::WireProtocol(ref msg)) if !msg.contains("secret-token-xyz")
        ));
        Ok(())
    }

    #[test]
    fn verified_role_connection_establish_poisons_on_protocol_and_query_errors()
    -> Result<(), PgStoreError> {
        // 1. probe_connection_pooling transport error
        let mut pool_err = PostureStubConn::healthy_for(RuntimeRole::App);
        pool_err.responses[0] = Err(PgStoreError::TransportIo("begin fail".to_owned()));
        assert!(matches!(
            VerifiedRoleConnection::establish(pool_err, RuntimeRole::App),
            Err(PgStoreError::TransportIo(_))
        ));

        // 2. posture_check_sql query error and empty row set
        let mut posture_err = PostureStubConn::healthy_for(RuntimeRole::App);
        posture_err.responses[4] = Err(PgStoreError::TransportIo("posture fail".to_owned()));
        assert!(matches!(
            VerifiedRoleConnection::establish(posture_err, RuntimeRole::App),
            Err(PgStoreError::TransportIo(_))
        ));
        let mut posture_empty = PostureStubConn::healthy_for(RuntimeRole::App);
        posture_empty.responses[4] = Ok(crate::wire::QueryResult {
            rows: vec![],
            command_tag: "SELECT 0".to_owned(),
        });
        assert!(matches!(
            VerifiedRoleConnection::establish(posture_empty, RuntimeRole::App),
            Err(PgStoreError::WireProtocol(_))
        ));

        // 3. Corrupt/NULL columns 0..=9 on posture row
        let base_cols = [
            Some("munio_app".to_owned()),
            Some("munio_app".to_owned()),
            Some("f".to_owned()),
            Some("f".to_owned()),
            Some("f".to_owned()),
            Some("f".to_owned()),
            Some("f".to_owned()),
            Some("f".to_owned()),
            Some("f".to_owned()),
            Some("f".to_owned()),
        ];
        for (idx, bad_val) in [
            (0, None),
            (1, None),
            (2, Some("bad".to_owned())),
            (3, Some("bad".to_owned())),
            (4, Some("bad".to_owned())),
            (5, Some("bad".to_owned())),
            (6, Some("bad".to_owned())),
            (7, Some("bad".to_owned())),
            (8, Some("bad".to_owned())),
            (9, Some("bad".to_owned())),
        ] {
            let mut cols = base_cols.clone().to_vec();
            cols[idx] = bad_val;
            let mut conn = PostureStubConn::healthy_for(RuntimeRole::App);
            conn.responses[4] = Ok(crate::wire::QueryResult {
                rows: vec![crate::wire::PgRow::new(cols)],
                command_tag: "SELECT 1".to_owned(),
            });
            assert!(matches!(
                VerifiedRoleConnection::establish(conn, RuntimeRole::App),
                Err(PgStoreError::WireProtocol(_))
            ));
        }

        // 4. member_roles_check_sql error, empty role name, NULL role name, and valid non-empty member
        let mut mem_err = PostureStubConn::healthy_for(RuntimeRole::App);
        mem_err.responses[5] = Err(PgStoreError::TransportIo("members fail".to_owned()));
        assert!(matches!(
            VerifiedRoleConnection::establish(mem_err, RuntimeRole::App),
            Err(PgStoreError::TransportIo(_))
        ));
        let mut mem_empty_str = PostureStubConn::healthy_for(RuntimeRole::App);
        mem_empty_str.responses[5] = Ok(crate::wire::QueryResult {
            rows: vec![crate::wire::PgRow::new(vec![Some(String::new())])],
            command_tag: "SELECT 1".to_owned(),
        });
        assert!(matches!(
            VerifiedRoleConnection::establish(mem_empty_str, RuntimeRole::App),
            Err(PgStoreError::WireProtocol(_))
        ));
        let mut mem_null = PostureStubConn::healthy_for(RuntimeRole::App);
        mem_null.responses[5] = Ok(crate::wire::QueryResult {
            rows: vec![crate::wire::PgRow::new(vec![None])],
            command_tag: "SELECT 1".to_owned(),
        });
        assert!(matches!(
            VerifiedRoleConnection::establish(mem_null, RuntimeRole::App),
            Err(PgStoreError::WireProtocol(_))
        ));
        let mut mem_forbidden = PostureStubConn::healthy_for(RuntimeRole::App);
        mem_forbidden.responses[5] = Ok(crate::wire::QueryResult {
            rows: vec![crate::wire::PgRow::new(vec![Some(
                "pg_read_all_data".to_owned(),
            )])],
            command_tag: "SELECT 1".to_owned(),
        });
        assert!(matches!(
            VerifiedRoleConnection::establish(mem_forbidden, RuntimeRole::App),
            Err(PgStoreError::RolePostureViolation { .. })
        ));

        // 5. ownership_check_sql error, empty rows, and non-u64 count
        let mut own_err = PostureStubConn::healthy_for(RuntimeRole::App);
        own_err.responses[6] = Err(PgStoreError::TransportIo("own fail".to_owned()));
        assert!(matches!(
            VerifiedRoleConnection::establish(own_err, RuntimeRole::App),
            Err(PgStoreError::TransportIo(_))
        ));
        let mut own_empty = PostureStubConn::healthy_for(RuntimeRole::App);
        own_empty.responses[6] = Ok(crate::wire::QueryResult {
            rows: vec![],
            command_tag: "SELECT 0".to_owned(),
        });
        assert!(matches!(
            VerifiedRoleConnection::establish(own_empty, RuntimeRole::App),
            Err(PgStoreError::WireProtocol(_))
        ));
        let mut own_nan = PostureStubConn::healthy_for(RuntimeRole::App);
        own_nan.responses[6] = Ok(crate::wire::QueryResult {
            rows: vec![crate::wire::PgRow::new(vec![Some("not-a-num".to_owned())])],
            command_tag: "SELECT 1".to_owned(),
        });
        assert!(matches!(
            VerifiedRoleConnection::establish(own_nan, RuntimeRole::App),
            Err(PgStoreError::WireProtocol(_))
        ));
        Ok(())
    }
}

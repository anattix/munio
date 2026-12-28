//! Normative PostgreSQL runtime role register, table-operation allowlist, and role posture
//! verification.
//!
//! Every runtime process authenticates under its own non-owner, non-superuser, non-`BYPASSRLS`
//! PostgreSQL role. Worker connections are never substituted with `munio_app`, and read-only roles
//! are never granted mutation privileges.

use std::collections::BTreeSet;

use crate::error::PgStoreError;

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
    /// non-`BYPASSRLS` posture, and absence of audit-tampering privileges.
    #[must_use]
    pub const fn posture_check_sql() -> &'static str {
        "SELECT current_user::text, session_user::text, r.rolsuper, r.rolbypassrls, \
         pg_catalog.has_parameter_privilege(current_user, 'log_min_messages', 'SET'), \
         COALESCE(pg_catalog.has_function_privilege(current_user, 'pg_stat_statements_reset()', 'EXECUTE'), false) \
         FROM pg_catalog.pg_roles r WHERE r.rolname = current_user"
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
    /// Transactional outbox events (`outbox_events`).
    OutboxEvents,
    /// Durable idempotency ledger (`idempotency_outcomes`).
    IdempotencyOutcomes,
    /// Tenant-scoped durable execution/import receipts (`durable_receipts`).
    DurableReceipts,
}

impl CoreTable {
    /// All core tables in deterministic schema creation order.
    pub const ALL: &'static [Self] = &[
        Self::Tenants,
        Self::TrustFloorVersions,
        Self::OutboxEvents,
        Self::IdempotencyOutcomes,
        Self::DurableReceipts,
    ];

    /// Canonical PostgreSQL table name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tenants => "tenants",
            Self::TrustFloorVersions => "trust_floor_versions",
            Self::OutboxEvents => "outbox_events",
            Self::IdempotencyOutcomes => "idempotency_outcomes",
            Self::DurableReceipts => "durable_receipts",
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
        // append/read on outbox_events and idempotency_outcomes.
        (RuntimeRole::App, CoreTable::Tenants, _) => true,
        (
            RuntimeRole::App,
            CoreTable::TrustFloorVersions
            | CoreTable::DurableReceipts
            | CoreTable::OutboxEvents
            | CoreTable::IdempotencyOutcomes,
            RoleOperation::Select | RoleOperation::Insert,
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
        // munio_worker_reconciler: SELECT + INSERT on durable_receipts; SELECT on trust_floor_versions.
        (
            RuntimeRole::WorkerReconciler,
            CoreTable::DurableReceipts,
            RoleOperation::Select | RoleOperation::Insert,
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
    /// Roles of which this connection is a member (excluding itself).
    pub member_roles: BTreeSet<String>,
}

/// Verify that `posture` satisfies every security invariant for `expected_role`:
/// - `current_user == expected_role.as_str()`
/// - `session_user == expected_role.as_str()` (prevents `SET ROLE` or `munio_app` substitution)
/// - `is_superuser == false`
/// - `bypass_rls == false`
/// - `can_set_log_min_messages == false` (prevents silencing per-statement guard logs)
/// - `can_reset_pg_stat_statements == false` (prevents clearing shape allowlist evidence)
/// - `member_roles` contains no other registered Munio runtime role or `pg_read_all_data` /
///   `pg_write_all_data` / `pg_execute_server_program` / `pg_monitor` / `rds_superuser`.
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
    for member in &posture.member_roles {
        if member == expected {
            continue;
        }
        if RuntimeRole::parse(member).is_some()
            || matches!(
                member.as_str(),
                "pg_read_all_data"
                    | "pg_write_all_data"
                    | "pg_execute_server_program"
                    | "pg_monitor"
                    | "pg_read_all_stats"
                    | "rds_superuser"
            )
        {
            return Err(PgStoreError::RolePostureViolation {
                expected_role,
                reason: format!("forbidden role membership `{member}`"),
            });
        }
    }
    Ok(())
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
            member_roles: BTreeSet::from([role.as_str().to_owned()]),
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

        // Forbidden memberships rejected (other Munio role or built-in privileged role).
        for forbidden in [
            "munio_worker_outbox",
            "pg_read_all_data",
            "pg_write_all_data",
            "pg_execute_server_program",
            "pg_monitor",
            "pg_read_all_stats",
            "rds_superuser",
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

        // Benign non-privileged group membership is allowed.
        let mut benign = healthy_posture(RuntimeRole::App);
        benign
            .member_roles
            .insert("munio_connection_pool".to_owned());
        assert!(verify_role_posture(RuntimeRole::App, &benign).is_ok());
    }
}

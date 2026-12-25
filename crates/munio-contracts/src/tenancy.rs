//! Tenancy identity contracts, fixed transaction-local PostgreSQL RLS context statements,
//! and normative PostgreSQL row-level security (RLS) DDL templates.
//!
//! This module provides the single authoritative definitions for:
//! - [`TenantId`] and [`TenantIdError`] (re-exported from [`crate::ids`]).
//! - [`ContextGucStatement`], mapping each transaction-local PostgreSQL context GUC
//!   to a fixed compile-time literal `SELECT set_config('<guc>', $1, true)` statement so GUC names
//!   are never derived from runtime input or bind parameters.
//! - [`RLS_RESTRICTIVE_TENANT_PREDICATE`], the exact normative restrictive row-level security
//!   predicate for tenant-owned tables.
//! - [`TenantRlsDdl`], [`ResolverRlsDdl`], [`ResolverLookupScope`],
//!   [`ResolverContextGucStatement`], [`validate_table_policy_uniqueness`], and [`RlsDdlError`],
//!   constructing validated schema-qualified PostgreSQL DDL bundles for both post-resolution
//!   application access and least-privilege pre-resolution discovery under strictly disjoint
//!   `NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB NOREPLICATION` roles.

use alloc::borrow::ToOwned;
use alloc::collections::BTreeSet;
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

pub use crate::ids::{TenantId, TenantIdError};

/// Maximum length of an unquoted PostgreSQL identifier (`NAMEDATALEN - 1`).
pub const MAX_PG_IDENTIFIER_LEN: usize = 63;

/// Normative PostgreSQL restrictive RLS predicate for tenant-owned tables.
///
/// The `NULLIF(..., '')` guard handles both fresh backends (`NULL`) and reused backends after a
/// transaction-local setting (`''`) so unset contexts always fail closed instead of raising a
/// cast error or matching any tenant row.
///
/// # Connection-Start & Reset Contract
///
/// Every new application or pre-resolution resolver PostgreSQL session MUST start with **zero**
/// pre-populated `munio.*` GUC defaults (`munio.tenant_id`, `munio.principal_id`,
/// `munio.principal_issuer`, `munio.principal_subject`, `munio.delegation_id`,
/// `munio.policy_revision`, `munio.request_id`, `munio.recovery_generation`,
/// `munio.resolver_lookup_mode`, `munio.resolver_tenant_id`, `munio.resolver_tenant_slug`,
/// `munio.resolver_principal_id`, `munio.resolver_principal_issuer`,
/// `munio.resolver_principal_subject`, `munio.resolver_delegation_id`, or any other custom
/// `munio.*` setting). The following default mechanisms are strictly forbidden for runtime roles
/// and databases (including empty-string assignments):
///
/// - Role-level and database-level catalog defaults (`ALTER ROLE ... SET munio.*`,
///   `ALTER ROLE ... IN DATABASE ... SET munio.*`, `ALTER ROLE ALL SET munio.*`,
///   `ALTER DATABASE ... SET munio.*`) on any runtime role, `PUBLIC`/all roles, or any role
///   connected to a runtime role via `MEMBER` reachability.
/// - Server-wide configuration defaults (`ALTER SYSTEM SET munio.*`, `postgresql.conf`, or
///   postmaster `-c munio.*=...` flags).
/// - Client startup options (`PGOPTIONS` / startup packet `-c munio.*=...`) and session-scoped
///   assignments (`SET munio.*` / `set_config('munio.*', ..., false)`).
///
/// Context bindings MUST be established strictly inside an explicit transaction using the fixed
/// compile-time transaction-local statements emitted by [`ContextGucStatement::sql`] or
/// [`ResolverContextGucStatement::sql`] (`SELECT set_config('<guc>', $1, true)`). On `COMMIT` or
/// `ROLLBACK`, PostgreSQL reverts every transaction-local `munio.*` setting to its empty default,
/// returning all RLS predicates to fail-closed zero-row visibility. Connection poolers recycling
/// sessions across checkouts MUST run `DISCARD ALL` (or `RESET ALL` when prepared statements are
/// managed explicitly), and storage adapters MUST run [`TenantRlsDdl::rls_posture_check_sql`] and
/// [`ResolverRlsDdl::rls_posture_check_sql`] on an unbound connection at startup/migration and
/// fail closed unless `rls_posture_valid` evaluates to `true`. Because
/// `pg_catalog.current_setting('<guc>', true)` inspects only the executing backend's current
/// configuration, protection across pooled connections also depends on the prescribed pool reset
/// and transaction-local binding of every canonical GUC (an optional per-checkout canonical-GUC
/// check can provide additional validation across connections).
///
/// # PostgreSQL Deployment Conditions
///
/// Binding transaction-local GUCs via [`ContextGucStatement`] is necessary but not sufficient by
/// itself to enforce tenant isolation in PostgreSQL. Every tenant-owned table MUST additionally
/// satisfy all of the following database conditions (generated canonically by [`TenantRlsDdl`]):
///
/// 1. **Table RLS activation:** `ALTER TABLE <table> ENABLE ROW LEVEL SECURITY;` MUST be active.
/// 2. **Owner defense-in-depth:** `ALTER TABLE <table> FORCE ROW LEVEL SECURITY;` MUST be active
///    to guard against accidental execution as the table owner. Note that `FORCE ROW LEVEL SECURITY`
///    does **not** constrain PostgreSQL superusers or roles granted `BYPASSRLS`.
/// 3. **Least-privilege execution role:** Application runtime connections MUST execute under a
///    dedicated non-owner database role created with
///    `NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB NOREPLICATION`.
/// 4. **Restrictive tenant policy:** Attach an `AS RESTRICTIVE FOR ALL` policy to the application
///    role with both `USING` and explicit `WITH CHECK` set to this predicate so reads (`SELECT`),
///    inserts (`INSERT`), updates (`UPDATE`), and deletes (`DELETE`) all fail closed to the bound
///    tenant and no additional permissive policy can widen cross-tenant visibility.
/// 5. **Permissive access policy:** Because PostgreSQL denies all access when only restrictive
///    policies exist, attach the applicable `AS PERMISSIVE` policy (or policies) granting intended
///    access to the application role.
pub const RLS_RESTRICTIVE_TENANT_PREDICATE: &str =
    "tenant_id = NULLIF(current_setting('munio.tenant_id', true), '')::uuid";

/// Canonical PostgreSQL `pg_catalog.pg_get_expr(expr, relid)` (non-pretty) representation of
/// [`RLS_RESTRICTIVE_TENANT_PREDICATE`] attested by [`TenantRlsDdl::rls_posture_check_sql`].
pub const RLS_RESTRICTIVE_TENANT_PREDICATE_PG_NORMALIZED: &str =
    "(tenant_id = (NULLIF(current_setting('munio.tenant_id'::text, true), ''::text))::uuid)";

/// Normative PostgreSQL restrictive RLS predicate for pre-resolution tenant discovery by either
/// canonical tenant UUID or canonical slug, strictly discriminated by `munio.resolver_lookup_mode`.
///
/// Using a single mode-discriminated policy on `"munio"."tenants"` avoids installing two separate
/// `AS RESTRICTIVE` policies for the same resolver role (which PostgreSQL would logically `AND`,
/// breaking single-key lookups). Adapters MUST bind `munio.resolver_lookup_mode` to either
/// [`RESOLVER_LOOKUP_MODE_TENANT_BY_ID`] or [`RESOLVER_LOOKUP_MODE_TENANT_BY_SLUG`], bind the
/// active lookup GUC, and explicitly clear the inactive lookup GUC to `''` within the transaction
/// so stale transaction-local values fail closed.
pub const RLS_RESOLVER_TENANT_DISCOVERY_PREDICATE: &str = "(NULLIF(current_setting('munio.resolver_lookup_mode', true), '') = 'tenant_by_id' AND tenant_id = NULLIF(current_setting('munio.resolver_tenant_id', true), '')::uuid AND NULLIF(current_setting('munio.resolver_tenant_slug', true), '') IS NULL) OR (NULLIF(current_setting('munio.resolver_lookup_mode', true), '') = 'tenant_by_slug' AND slug = NULLIF(current_setting('munio.resolver_tenant_slug', true), '') AND NULLIF(current_setting('munio.resolver_tenant_id', true), '') IS NULL)";

/// Canonical PostgreSQL `pg_catalog.pg_get_expr(polqual, polrelid)` (non-pretty) representation of
/// [`RLS_RESOLVER_TENANT_DISCOVERY_PREDICATE`] attested by [`ResolverRlsDdl::rls_posture_check_sql`].
pub const RLS_RESOLVER_TENANT_DISCOVERY_PREDICATE_PG_NORMALIZED: &str = "(((NULLIF(current_setting('munio.resolver_lookup_mode'::text, true), ''::text) = 'tenant_by_id'::text) AND (tenant_id = (NULLIF(current_setting('munio.resolver_tenant_id'::text, true), ''::text))::uuid) AND (NULLIF(current_setting('munio.resolver_tenant_slug'::text, true), ''::text) IS NULL)) OR ((NULLIF(current_setting('munio.resolver_lookup_mode'::text, true), ''::text) = 'tenant_by_slug'::text) AND (slug = NULLIF(current_setting('munio.resolver_tenant_slug'::text, true), ''::text)) AND (NULLIF(current_setting('munio.resolver_tenant_id'::text, true), ''::text) IS NULL)))";

/// Mode discriminator value for `munio.resolver_lookup_mode` when resolving a tenant by UUID.
pub const RESOLVER_LOOKUP_MODE_TENANT_BY_ID: &str = "tenant_by_id";

/// Mode discriminator value for `munio.resolver_lookup_mode` when resolving a tenant by canonical
/// slug.
pub const RESOLVER_LOOKUP_MODE_TENANT_BY_SLUG: &str = "tenant_by_slug";

/// Normative PostgreSQL restrictive RLS predicate for pre-resolution principal-binding lookup.
pub const RLS_RESOLVER_PRINCIPAL_BINDING_PREDICATE: &str = "tenant_id = NULLIF(current_setting('munio.resolver_tenant_id', true), '')::uuid AND principal_id = NULLIF(current_setting('munio.resolver_principal_id', true), '') AND issuer = NULLIF(current_setting('munio.resolver_principal_issuer', true), '') AND subject = NULLIF(current_setting('munio.resolver_principal_subject', true), '')";

/// Canonical PostgreSQL `pg_catalog.pg_get_expr(polqual, polrelid)` (non-pretty) representation of
/// [`RLS_RESOLVER_PRINCIPAL_BINDING_PREDICATE`] attested by
/// [`ResolverRlsDdl::rls_posture_check_sql`].
pub const RLS_RESOLVER_PRINCIPAL_BINDING_PREDICATE_PG_NORMALIZED: &str = "((tenant_id = (NULLIF(current_setting('munio.resolver_tenant_id'::text, true), ''::text))::uuid) AND (principal_id = NULLIF(current_setting('munio.resolver_principal_id'::text, true), ''::text)) AND (issuer = NULLIF(current_setting('munio.resolver_principal_issuer'::text, true), ''::text)) AND (subject = NULLIF(current_setting('munio.resolver_principal_subject'::text, true), ''::text)))";

/// Normative PostgreSQL restrictive RLS predicate for pre-resolution delegation lookup scoped by
/// grantor tenant and delegation identifier.
pub const RLS_RESOLVER_DELEGATION_PREDICATE: &str = "grantor_tenant_id = NULLIF(current_setting('munio.resolver_tenant_id', true), '')::uuid AND delegation_id = NULLIF(current_setting('munio.resolver_delegation_id', true), '')";

/// Canonical PostgreSQL `pg_catalog.pg_get_expr(polqual, polrelid)` (non-pretty) representation of
/// [`RLS_RESOLVER_DELEGATION_PREDICATE`] attested by [`ResolverRlsDdl::rls_posture_check_sql`].
pub const RLS_RESOLVER_DELEGATION_PREDICATE_PG_NORMALIZED: &str = "((grantor_tenant_id = (NULLIF(current_setting('munio.resolver_tenant_id'::text, true), ''::text))::uuid) AND (delegation_id = NULLIF(current_setting('munio.resolver_delegation_id'::text, true), ''::text)))";

/// Error returned when constructing a [`TenantRlsDdl`] or [`ResolverRlsDdl`] bundle from invalid
/// parameters.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum RlsDdlError {
    /// A PostgreSQL identifier failed strict canonical unquoted lowercase ASCII validation
    /// (`[a-z_][a-z0-9_]{0,62}`).
    InvalidIdentifier {
        /// Logical parameter name.
        field: &'static str,
    },
    /// The restrictive and permissive policy names (or policy names across bundles on the same
    /// table) must be distinct.
    DuplicatePolicyName,
    /// Reserved, contextual, or predefined PostgreSQL system role specifications (`public`,
    /// `current_user`, `current_role`, `session_user`, `none`, or `pg_*`) cannot be used as an
    /// RLS database role.
    ReservedRoleName,
    /// The pre-resolution resolver role name and post-resolution application role name supplied
    /// to DDL construction must be distinct.
    ///
    /// Runtime database catalog role-membership disjointness (ensuring neither role inherits
    /// membership in the other and neither holds `SUPERUSER`/`BYPASSRLS`) must additionally be
    /// verified by storage adapters using [`ResolverRlsDdl::role_disjointness_check_sql`].
    OverlappingRoles,
}

impl fmt::Display for RlsDdlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidIdentifier { field } => write!(
                f,
                "invalid canonical PostgreSQL identifier for `{field}` (expected [a-z_][a-z0-9_]{{0,62}})"
            ),
            Self::DuplicatePolicyName => f.write_str(
                "RLS policy names on the same table must be distinct",
            ),
            Self::ReservedRoleName => f.write_str(
                "reserved, contextual, or predefined `pg_*` PostgreSQL role cannot be used as an RLS database role",
            ),
            Self::OverlappingRoles => f.write_str(
                "resolver and application RLS database role names must be distinct",
            ),
        }
    }
}

impl core::error::Error for RlsDdlError {}

fn is_canonical_pg_identifier_bytes(bytes: &[u8]) -> bool {
    if bytes.is_empty() || bytes.len() > MAX_PG_IDENTIFIER_LEN {
        return false;
    }
    if !matches!(bytes[0], b'a'..=b'z' | b'_') {
        return false;
    }
    bytes[1..]
        .iter()
        .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_'))
}

/// Return `true` iff `raw` is a canonical lowercase PostgreSQL identifier
/// (`^[a-z_][a-z0-9_]{0,62}$`).
#[must_use]
pub fn is_canonical_pg_identifier(raw: &str) -> bool {
    is_canonical_pg_identifier_bytes(raw.as_bytes())
}

/// Return `true` iff `raw` is a PostgreSQL reserved, contextual, or predefined system role
/// specification (`public`, `current_user`, `current_role`, `session_user`, `none`, or any
/// `pg_*` predefined role such as `pg_database_owner` or `pg_read_all_data`) that must never be
/// accepted as a literal application or resolver role in generated RLS policy DDL.
#[must_use]
pub fn is_reserved_pg_role_name(raw: &str) -> bool {
    matches!(
        raw,
        "public" | "current_user" | "current_role" | "session_user" | "none"
    ) || raw.starts_with("pg_")
}

fn sql_escape_single_quotes(raw: &str) -> String {
    raw.replace('\'', "''")
}

const PG_SETTINGS_ABSENCE_SQL: &str = "NOT EXISTS (SELECT 1 FROM pg_catalog.pg_settings s WHERE pg_catalog.lower(s.name) LIKE 'munio.%' AND (COALESCE(s.source, '') <> 'default' OR COALESCE(s.setting, '') <> '' OR COALESCE(s.reset_val, '') <> '' OR COALESCE(s.boot_val, '') <> ''))";

fn pg_current_munio_guc_absence_sql() -> String {
    let clauses: Vec<String> = ContextGucStatement::ALL
        .iter()
        .map(|stmt| stmt.guc_name())
        .chain(
            ResolverContextGucStatement::ALL
                .iter()
                .map(|stmt| stmt.guc_name()),
        )
        .map(|guc| format!("COALESCE(pg_catalog.current_setting('{guc}', true), '') = ''"))
        .collect();
    format!("({})", clauses.join(" AND "))
}

fn pg_db_role_setting_absence_sql(role_match_predicate: &str) -> String {
    format!(
        "NOT EXISTS (SELECT 1 FROM pg_catalog.pg_db_role_setting drs WHERE drs.setdatabase IN (0::oid, d.oid) AND (drs.setrole = 0::oid OR EXISTS (SELECT 1 FROM pg_catalog.pg_roles sr WHERE sr.oid = drs.setrole AND ({role_match_predicate}))) AND EXISTS (SELECT 1 FROM pg_catalog.unnest(drs.setconfig) AS cfg(entry) WHERE pg_catalog.btrim(pg_catalog.lower(pg_catalog.split_part(cfg.entry, '=', 1))) LIKE 'munio.%'))"
    )
}

/// Validated, normative PostgreSQL row-level security DDL statements for a schema-qualified
/// tenant-owned table.
///
/// Generates the exact table-activation, owner-hardening, restrictive tenant-isolation policy, and
/// paired permissive access policy required alongside transaction-local [`ContextGucStatement`]
/// bindings, double-quoting every validated schema, table, policy, and literal role identifier so
/// migrations never depend on session `search_path` and SQL keywords never cause syntax errors or
/// keyword misinterpretation:
///
/// 1. `ALTER TABLE "<schema>"."<table>" ENABLE ROW LEVEL SECURITY;`
/// 2. `ALTER TABLE "<schema>"."<table>" FORCE ROW LEVEL SECURITY;`
/// 3. `CREATE POLICY "<restrictive>" ON "<schema>"."<table>" AS RESTRICTIVE FOR ALL TO "<app_role>" USING (<pred>) WITH CHECK (<pred>);`
/// 4. `CREATE POLICY "<permissive>" ON "<schema>"."<table>" AS PERMISSIVE FOR ALL TO "<app_role>" USING (<pred>) WITH CHECK (<pred>);`
///
/// where `<pred>` is [`RLS_RESTRICTIVE_TENANT_PREDICATE`].
///
/// # Role Prerequisite
///
/// Provision `<app_role>` as a dedicated **non-owner** role with
/// `NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB NOREPLICATION`.
/// `FORCE ROW LEVEL SECURITY` protects against accidental table-owner execution, but PostgreSQL
/// superusers and roles with `BYPASSRLS` still bypass row-level security, `CREATEROLE` allows
/// non-superuser role-membership administration (especially on PostgreSQL 15), `CREATEDB` grants
/// database-creation authority outside tenant scope, and `REPLICATION` grants database-wide
/// replication/logical-decoding capabilities outside tenant-scoped queries. Keep `<app_role>`
/// strictly disjoint from any pre-resolution resolver role provisioned via [`ResolverRlsDdl`]
/// (neither role may be granted membership in the other) so application-role restrictive policies
/// never apply to pre-resolution lookups and resolver read policies never widen application access.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TenantRlsDdl {
    schema: String,
    table: String,
    app_role: String,
    restrictive_policy_name: String,
    permissive_policy_name: String,
    enable_rls: String,
    force_rls: String,
    restrictive_policy: String,
    permissive_policy: String,
}

impl TenantRlsDdl {
    /// Construct a validated schema-qualified PostgreSQL RLS DDL bundle for `"<schema>"."<table>"`
    /// accessed by the non-owner `NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB NOREPLICATION`
    /// application role `app_role`.
    ///
    /// Both the restrictive and permissive `FOR ALL` policies include explicit `USING` and
    /// `WITH CHECK` clauses bound to [`RLS_RESTRICTIVE_TENANT_PREDICATE`].
    ///
    /// # Errors
    ///
    /// Returns [`RlsDdlError::InvalidIdentifier`] if any identifier fails
    /// [`is_canonical_pg_identifier`], [`RlsDdlError::ReservedRoleName`] if `app_role` is a
    /// reserved, contextual, or predefined `pg_*` PostgreSQL role (`public`, `current_user`,
    /// `current_role`, `session_user`, `none`, or `pg_*`), or [`RlsDdlError::DuplicatePolicyName`]
    /// if `restrictive_policy_name == permissive_policy_name`.
    pub fn new(
        schema: &str,
        table: &str,
        app_role: &str,
        restrictive_policy_name: &str,
        permissive_policy_name: &str,
    ) -> Result<Self, RlsDdlError> {
        if !is_canonical_pg_identifier(schema) {
            return Err(RlsDdlError::InvalidIdentifier { field: "schema" });
        }
        if !is_canonical_pg_identifier(table) {
            return Err(RlsDdlError::InvalidIdentifier { field: "table" });
        }
        if !is_canonical_pg_identifier(app_role) {
            return Err(RlsDdlError::InvalidIdentifier { field: "app_role" });
        }
        if is_reserved_pg_role_name(app_role) {
            return Err(RlsDdlError::ReservedRoleName);
        }
        if !is_canonical_pg_identifier(restrictive_policy_name) {
            return Err(RlsDdlError::InvalidIdentifier {
                field: "restrictive_policy_name",
            });
        }
        if !is_canonical_pg_identifier(permissive_policy_name) {
            return Err(RlsDdlError::InvalidIdentifier {
                field: "permissive_policy_name",
            });
        }
        if restrictive_policy_name == permissive_policy_name {
            return Err(RlsDdlError::DuplicatePolicyName);
        }

        let enable_rls = format!("ALTER TABLE \"{schema}\".\"{table}\" ENABLE ROW LEVEL SECURITY;");
        let force_rls = format!("ALTER TABLE \"{schema}\".\"{table}\" FORCE ROW LEVEL SECURITY;");
        let restrictive_policy = format!(
            "CREATE POLICY \"{restrictive_policy_name}\" ON \"{schema}\".\"{table}\" AS RESTRICTIVE FOR ALL TO \"{app_role}\" USING ({RLS_RESTRICTIVE_TENANT_PREDICATE}) WITH CHECK ({RLS_RESTRICTIVE_TENANT_PREDICATE});"
        );
        let permissive_policy = format!(
            "CREATE POLICY \"{permissive_policy_name}\" ON \"{schema}\".\"{table}\" AS PERMISSIVE FOR ALL TO \"{app_role}\" USING ({RLS_RESTRICTIVE_TENANT_PREDICATE}) WITH CHECK ({RLS_RESTRICTIVE_TENANT_PREDICATE});"
        );

        Ok(Self {
            schema: schema.to_owned(),
            table: table.to_owned(),
            app_role: app_role.to_owned(),
            restrictive_policy_name: restrictive_policy_name.to_owned(),
            permissive_policy_name: permissive_policy_name.to_owned(),
            enable_rls,
            force_rls,
            restrictive_policy,
            permissive_policy,
        })
    }

    /// Return the validated PostgreSQL schema name.
    #[must_use]
    pub fn schema(&self) -> &str {
        &self.schema
    }

    /// Return the validated tenant-owned table name.
    #[must_use]
    pub fn table(&self) -> &str {
        &self.table
    }

    /// Return the validated non-owner
    /// `NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB NOREPLICATION` application role name.
    #[must_use]
    pub fn app_role(&self) -> &str {
        &self.app_role
    }

    /// Return the validated restrictive policy identifier.
    #[must_use]
    pub fn restrictive_policy_name(&self) -> &str {
        &self.restrictive_policy_name
    }

    /// Return the validated permissive policy identifier.
    #[must_use]
    pub fn permissive_policy_name(&self) -> &str {
        &self.permissive_policy_name
    }

    /// Return the `ALTER TABLE ... ENABLE ROW LEVEL SECURITY;` statement.
    #[must_use]
    pub fn enable_rls(&self) -> &str {
        &self.enable_rls
    }

    /// Return the `ALTER TABLE ... FORCE ROW LEVEL SECURITY;` statement.
    #[must_use]
    pub fn force_rls(&self) -> &str {
        &self.force_rls
    }

    /// Return the `CREATE POLICY ... AS RESTRICTIVE FOR ALL ... USING (...) WITH CHECK (...);`
    /// statement bound to [`RLS_RESTRICTIVE_TENANT_PREDICATE`].
    #[must_use]
    pub fn restrictive_policy(&self) -> &str {
        &self.restrictive_policy
    }

    /// Return the paired `CREATE POLICY ... AS PERMISSIVE FOR ALL ... USING (...) WITH CHECK (...);`
    /// statement granting tenant-scoped access to [`Self::app_role`].
    #[must_use]
    pub fn permissive_policy(&self) -> &str {
        &self.permissive_policy
    }

    /// Return all ordered DDL statements required to configure row-level security on [`Self::table`].
    #[must_use]
    pub fn statements(&self) -> Vec<&str> {
        vec![
            &self.enable_rls,
            &self.force_rls,
            &self.restrictive_policy,
            &self.permissive_policy,
        ]
    }

    /// Render the ordered DDL statements as a newline-terminated SQL migration script.
    #[must_use]
    pub fn to_sql_script(&self) -> String {
        format!(
            "{}\n{}\n{}\n{}\n",
            self.enable_rls, self.force_rls, self.restrictive_policy, self.permissive_policy
        )
    }

    /// Return the expected PostgreSQL `pg_catalog.pg_get_expr(expr, relid)` normalized predicate
    /// attested by [`Self::rls_posture_check_sql`].
    #[must_use]
    pub const fn expected_pg_normalized_predicate(&self) -> &'static str {
        RLS_RESTRICTIVE_TENANT_PREDICATE_PG_NORMALIZED
    }

    /// Return a fail-closed PostgreSQL catalog verification query checking complete tenant RLS
    /// deployment posture on `"<schema>"."<table>"`:
    /// - [`Self::app_role`] exists in `pg_catalog.pg_roles`, does not directly hold `SUPERUSER`,
    ///   `BYPASSRLS`, `CREATEROLE`, `CREATEDB`, or `REPLICATION`, and does not hold direct or
    ///   indirect `MEMBER` reachability (`pg_catalog.pg_has_role(..., 'MEMBER')`) to any role
    ///   holding `rolsuper`, `rolbypassrls`, `rolcreaterole`, `rolcreatedb`, or `rolreplication`,
    /// - `"<schema>"."<table>"` is a non-partitioned regular table (`c.relkind = 'r' AND NOT
    ///   c.relispartition`) in `pg_catalog.pg_class` with both `relrowsecurity = true` (`ENABLE
    ///   ROW LEVEL SECURITY`) and `relforcerowsecurity = true` (`FORCE ROW LEVEL SECURITY`);
    ///   partitioned parent tables (`relkind = 'p'`) and child partitions (`relispartition = true`)
    ///   are rejected fail-closed so uninspected partition leaves cannot silently bypass RLS,
    /// - [`Self::app_role`] neither owns the table (`c.relowner`) or its containing schema
    ///   (`n.nspowner`) nor holds direct or indirect `MEMBER` reachability in either owner role,
    /// - neither `PUBLIC`, [`Self::app_role`], nor any role reachable via `MEMBER` from
    ///   [`Self::app_role`] holds `CREATE` privilege on the containing schema `"<schema>"`
    ///   (`pg_catalog.has_schema_privilege(..., n.oid, 'CREATE')`), preventing schema-level object
    ///   shadowing or privilege escalation while permitting least-privilege `USAGE`,
    /// - `PUBLIC` holds zero table or column privileges on `"<schema>"."<table>"`,
    /// - no alternate role `p` (`p.oid <> a.oid`) reachable via membership from [`Self::app_role`]
    ///   (`pg_catalog.pg_has_role(a.oid, p.oid, 'MEMBER')`) holds any table or column privilege on
    ///   `"<schema>"."<table>"`, preventing `SET ROLE` escapes from role-scoped policies,
    /// - [`Self::app_role`] holds no effective `TRUNCATE`, `REFERENCES`, or `TRIGGER` table
    ///   privilege and no effective column-level `REFERENCES` privilege (covering direct grants,
    ///   `PUBLIC`, and inherited role memberships via `pg_catalog.has_table_privilege` and
    ///   `pg_catalog.has_any_column_privilege`), because PostgreSQL exempts `TRUNCATE` and
    ///   `REFERENCES` from row-level security even when `FORCE ROW LEVEL SECURITY` is enabled,
    /// - no unexpected `pg_catalog.pg_policy` row (`polname NOT IN (restrictive, permissive)`)
    ///   applies to [`Self::app_role`] directly, via `PUBLIC` (`0::oid = ANY(polroles)`), or via
    ///   any role [`Self::app_role`] is a member of (while allowing disjoint resolver policies
    ///   scoped exclusively to a separate resolver role on shared resolution tables), and
    /// - `pg_catalog.pg_policy` contains both the expected `AS RESTRICTIVE FOR ALL` policy
    ///   ([`Self::restrictive_policy_name`]) and the paired `AS PERMISSIVE FOR ALL` policy
    ///   ([`Self::permissive_policy_name`]) targeting exclusively [`Self::app_role`] whose
    ///   deparsed `USING` (`pg_catalog.pg_get_expr(pol.polqual, pol.polrelid)`) and `WITH CHECK`
    ///   (`pg_catalog.pg_get_expr(pol.polwithcheck, pol.polrelid)`) predicates exactly equal
    ///   [`RLS_RESTRICTIVE_TENANT_PREDICATE_PG_NORMALIZED`],
    /// - `pg_catalog.pg_db_role_setting` contains zero `munio.*` defaults (including empty-string
    ///   defaults) scoped cluster-wide (`setdatabase = 0`) or to `current_database()` for all
    ///   roles (`setrole = 0`), [`Self::app_role`], or any role connected to [`Self::app_role`]
    ///   via `MEMBER` reachability in either direction (covering parent roles and login roles
    ///   granted membership in [`Self::app_role`]),
    /// - `pg_catalog.current_setting('<guc>', true)` evaluates to unset or empty (`''`) in the
    ///   executing session for every canonical application and resolver GUC in
    ///   [`ContextGucStatement::ALL`] and [`ResolverContextGucStatement::ALL`] (catching
    ///   `ALTER SYSTEM`, `postgresql.conf`, startup `-c`/`PGOPTIONS`, and leaked session-scoped
    ///   `SET munio.*` values when visible in the executing session, even though PostgreSQL marks
    ///   unregistered custom placeholder GUCs with `GUC_NO_SHOW_ALL`, omitting them from
    ///   `pg_catalog.pg_settings`; protection across other pooled connections also depends on the
    ///   prescribed pool reset and transaction-local binding of every canonical GUC, with an
    ///   optional per-checkout canonical-GUC check for additional validation), and
    /// - `pg_catalog.pg_settings` contains zero active, server-default, or non-`default`-source
    ///   `munio.*` GUC settings (covering any extension-registered `munio.*` parameters visible in
    ///   `pg_settings`).
    ///
    /// Live PostgreSQL execution of the generated DDL and this posture check (including direct,
    /// `PUBLIC`, inherited grant, and session-default negative cases plus default-free fresh
    /// session positive controls across PostgreSQL 15, 16, 17, 18, and 19) is exercised by the
    /// `munio-tenancy` live PostgreSQL conformance suite (`pg_rls_conformance`) and MUST also be
    /// executed by storage adapters on an unbound connection at startup/migration, failing closed
    /// unless `rls_posture_valid` evaluates to `true`.
    #[must_use]
    pub fn rls_posture_check_sql(&self) -> String {
        let expected_expr = sql_escape_single_quotes(self.expected_pg_normalized_predicate());
        let db_role_defaults_absent = pg_db_role_setting_absence_sql(
            "pg_catalog.pg_has_role(a.oid, sr.oid, 'MEMBER') OR pg_catalog.pg_has_role(sr.oid, a.oid, 'MEMBER')",
        );
        let current_gucs_absent = pg_current_munio_guc_absence_sql();
        format!(
            "SELECT COALESCE((SELECT NOT a.rolsuper AND NOT a.rolbypassrls AND NOT a.rolcreaterole AND NOT a.rolcreatedb AND NOT a.rolreplication AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles p WHERE (p.rolsuper OR p.rolbypassrls OR p.rolcreaterole OR p.rolcreatedb OR p.rolreplication) AND pg_catalog.pg_has_role(a.oid, p.oid, 'MEMBER')) AND {db_role_defaults_absent} AND {current_gucs_absent} AND {PG_SETTINGS_ABSENCE_SQL} AND c.relowner <> a.oid AND NOT pg_catalog.pg_has_role(a.oid, c.relowner, 'MEMBER') AND n.nspowner <> a.oid AND NOT pg_catalog.pg_has_role(a.oid, n.nspowner, 'MEMBER') AND NOT pg_catalog.has_schema_privilege('public', n.oid, 'CREATE') AND NOT pg_catalog.has_schema_privilege(a.oid, n.oid, 'CREATE') AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles p WHERE p.oid <> a.oid AND pg_catalog.pg_has_role(a.oid, p.oid, 'MEMBER') AND pg_catalog.has_schema_privilege(p.oid, n.oid, 'CREATE')) AND c.relrowsecurity AND c.relforcerowsecurity AND NOT pg_catalog.has_table_privilege('public', c.oid, 'SELECT') AND NOT pg_catalog.has_table_privilege('public', c.oid, 'INSERT') AND NOT pg_catalog.has_table_privilege('public', c.oid, 'UPDATE') AND NOT pg_catalog.has_table_privilege('public', c.oid, 'DELETE') AND NOT pg_catalog.has_table_privilege('public', c.oid, 'TRUNCATE') AND NOT pg_catalog.has_table_privilege('public', c.oid, 'REFERENCES') AND NOT pg_catalog.has_table_privilege('public', c.oid, 'TRIGGER') AND NOT pg_catalog.has_any_column_privilege('public', c.oid, 'SELECT') AND NOT pg_catalog.has_any_column_privilege('public', c.oid, 'INSERT') AND NOT pg_catalog.has_any_column_privilege('public', c.oid, 'UPDATE') AND NOT pg_catalog.has_any_column_privilege('public', c.oid, 'REFERENCES') AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles p WHERE p.oid <> a.oid AND pg_catalog.pg_has_role(a.oid, p.oid, 'MEMBER') AND (pg_catalog.has_table_privilege(p.oid, c.oid, 'SELECT') OR pg_catalog.has_table_privilege(p.oid, c.oid, 'INSERT') OR pg_catalog.has_table_privilege(p.oid, c.oid, 'UPDATE') OR pg_catalog.has_table_privilege(p.oid, c.oid, 'DELETE') OR pg_catalog.has_table_privilege(p.oid, c.oid, 'TRUNCATE') OR pg_catalog.has_table_privilege(p.oid, c.oid, 'REFERENCES') OR pg_catalog.has_table_privilege(p.oid, c.oid, 'TRIGGER') OR pg_catalog.has_any_column_privilege(p.oid, c.oid, 'SELECT') OR pg_catalog.has_any_column_privilege(p.oid, c.oid, 'INSERT') OR pg_catalog.has_any_column_privilege(p.oid, c.oid, 'UPDATE') OR pg_catalog.has_any_column_privilege(p.oid, c.oid, 'REFERENCES'))) AND NOT pg_catalog.has_table_privilege(a.oid, c.oid, 'TRUNCATE') AND NOT pg_catalog.has_table_privilege(a.oid, c.oid, 'REFERENCES') AND NOT pg_catalog.has_table_privilege(a.oid, c.oid, 'TRIGGER') AND NOT pg_catalog.has_any_column_privilege(a.oid, c.oid, 'REFERENCES') AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_policy xpol WHERE xpol.polrelid = c.oid AND xpol.polname NOT IN ('{rp}', '{pp}') AND (0::oid = ANY(xpol.polroles) OR EXISTS (SELECT 1 FROM unnest(xpol.polroles) AS pr(role_oid) WHERE pg_catalog.pg_has_role(a.oid, pr.role_oid, 'MEMBER')))) AND EXISTS (SELECT 1 FROM pg_catalog.pg_policy pol WHERE pol.polrelid = c.oid AND pol.polname = '{rp}' AND NOT pol.polpermissive AND pol.polcmd = '*' AND pol.polroles = ARRAY[a.oid]::oid[] AND pol.polqual IS NOT NULL AND pg_catalog.pg_get_expr(pol.polqual, pol.polrelid) = '{expr}' AND pol.polwithcheck IS NOT NULL AND pg_catalog.pg_get_expr(pol.polwithcheck, pol.polrelid) = '{expr}') AND EXISTS (SELECT 1 FROM pg_catalog.pg_policy pol WHERE pol.polrelid = c.oid AND pol.polname = '{pp}' AND pol.polpermissive AND pol.polcmd = '*' AND pol.polroles = ARRAY[a.oid]::oid[] AND pol.polqual IS NOT NULL AND pg_catalog.pg_get_expr(pol.polqual, pol.polrelid) = '{expr}' AND pol.polwithcheck IS NOT NULL AND pg_catalog.pg_get_expr(pol.polwithcheck, pol.polrelid) = '{expr}') FROM pg_catalog.pg_roles a JOIN pg_catalog.pg_database d ON d.datname = pg_catalog.current_database() JOIN pg_catalog.pg_namespace n ON n.nspname = '{s}' JOIN pg_catalog.pg_class c ON c.relnamespace = n.oid AND c.relname = '{t}' AND c.relkind = 'r' AND NOT c.relispartition WHERE a.rolname = '{a}'), false) AS rls_posture_valid;",
            a = self.app_role,
            s = self.schema,
            t = self.table,
            rp = self.restrictive_policy_name,
            pp = self.permissive_policy_name,
            expr = expected_expr,
        )
    }
}

/// Fixed transaction-local PostgreSQL lookup GUC statements used exclusively by the
/// least-privilege pre-resolution resolver role before full [`ContextGucStatement`] bindings are
/// established.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum ResolverContextGucStatement {
    /// Bind `munio.resolver_lookup_mode` to [`RESOLVER_LOOKUP_MODE_TENANT_BY_ID`] or
    /// [`RESOLVER_LOOKUP_MODE_TENANT_BY_SLUG`] when querying `"munio"."tenants"`.
    LookupMode,
    /// Bind `munio.resolver_tenant_id` to the validated target or grantor tenant UUID (or `''`
    /// when inactive under slug-only discovery).
    TenantId,
    /// Bind `munio.resolver_tenant_slug` to the validated canonical tenant slug (or `''` when
    /// inactive under UUID-only discovery).
    TenantSlug,
    /// Bind `munio.resolver_principal_id` to the verified canonical principal identifier.
    PrincipalId,
    /// Bind `munio.resolver_principal_issuer` to the verified identity issuer identifier.
    PrincipalIssuer,
    /// Bind `munio.resolver_principal_subject` to the verified identity subject identifier.
    PrincipalSubject,
    /// Bind `munio.resolver_delegation_id` to the validated delegation identifier.
    DelegationId,
}

impl ResolverContextGucStatement {
    /// All normative resolver lookup GUC statements in canonical order.
    pub const ALL: &'static [Self] = &[
        Self::LookupMode,
        Self::TenantId,
        Self::TenantSlug,
        Self::PrincipalId,
        Self::PrincipalIssuer,
        Self::PrincipalSubject,
        Self::DelegationId,
    ];

    /// Return all normative resolver lookup GUC statements in canonical order.
    #[must_use]
    pub const fn all() -> &'static [Self] {
        Self::ALL
    }

    /// Return the fixed literal PostgreSQL custom GUC name for this resolver lookup dimension.
    #[must_use]
    pub const fn guc_name(self) -> &'static str {
        match self {
            Self::LookupMode => "munio.resolver_lookup_mode",
            Self::TenantId => "munio.resolver_tenant_id",
            Self::TenantSlug => "munio.resolver_tenant_slug",
            Self::PrincipalId => "munio.resolver_principal_id",
            Self::PrincipalIssuer => "munio.resolver_principal_issuer",
            Self::PrincipalSubject => "munio.resolver_principal_subject",
            Self::DelegationId => "munio.resolver_delegation_id",
        }
    }

    /// Return the fixed literal transaction-local `set_config` statement for this resolver GUC.
    #[must_use]
    pub const fn sql(self) -> &'static str {
        match self {
            Self::LookupMode => "SELECT set_config('munio.resolver_lookup_mode', $1, true)",
            Self::TenantId => "SELECT set_config('munio.resolver_tenant_id', $1, true)",
            Self::TenantSlug => "SELECT set_config('munio.resolver_tenant_slug', $1, true)",
            Self::PrincipalId => "SELECT set_config('munio.resolver_principal_id', $1, true)",
            Self::PrincipalIssuer => {
                "SELECT set_config('munio.resolver_principal_issuer', $1, true)"
            }
            Self::PrincipalSubject => {
                "SELECT set_config('munio.resolver_principal_subject', $1, true)"
            }
            Self::DelegationId => "SELECT set_config('munio.resolver_delegation_id', $1, true)",
        }
    }
}

/// Pre-resolution discovery table scope supported by [`ResolverRlsDdl`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum ResolverLookupScope {
    /// Unified mode-discriminated tenant discovery supporting either exact UUID lookup
    /// (`munio.resolver_lookup_mode = 'tenant_by_id'`) or exact canonical slug lookup
    /// (`munio.resolver_lookup_mode = 'tenant_by_slug'`) under a single policy pair on the
    /// tenants table.
    TenantDiscovery,
    /// Principal binding lookup by exact `(tenant_id, principal_id, issuer, subject)` tuple.
    PrincipalBinding,
    /// Cross-tenant delegation lookup by exact `(grantor_tenant_id, delegation_id)` tuple.
    DelegationByGrantorAndId,
}

impl ResolverLookupScope {
    /// Return the exact fail-closed PostgreSQL RLS predicate enforcing verified lookup inputs for
    /// this pre-resolution discovery scope.
    #[must_use]
    pub const fn predicate(self) -> &'static str {
        match self {
            Self::TenantDiscovery => RLS_RESOLVER_TENANT_DISCOVERY_PREDICATE,
            Self::PrincipalBinding => RLS_RESOLVER_PRINCIPAL_BINDING_PREDICATE,
            Self::DelegationByGrantorAndId => RLS_RESOLVER_DELEGATION_PREDICATE,
        }
    }

    /// Return the canonical PostgreSQL `pg_catalog.pg_get_expr(polqual, polrelid)` (non-pretty)
    /// representation of [`Self::predicate`] attested by
    /// [`ResolverRlsDdl::rls_posture_check_sql`].
    #[must_use]
    pub const fn pg_normalized_predicate(self) -> &'static str {
        match self {
            Self::TenantDiscovery => RLS_RESOLVER_TENANT_DISCOVERY_PREDICATE_PG_NORMALIZED,
            Self::PrincipalBinding => RLS_RESOLVER_PRINCIPAL_BINDING_PREDICATE_PG_NORMALIZED,
            Self::DelegationByGrantorAndId => RLS_RESOLVER_DELEGATION_PREDICATE_PG_NORMALIZED,
        }
    }

    /// Return the exact set of transaction-local [`ResolverContextGucStatement`] bindings that
    /// adapters MUST explicitly set before executing a query under this discovery scope.
    ///
    /// For [`Self::TenantDiscovery`], all three GUCs (`LookupMode`, `TenantId`, `TenantSlug`)
    /// must be bound in the transaction: set `LookupMode` to
    /// [`RESOLVER_LOOKUP_MODE_TENANT_BY_ID`] or [`RESOLVER_LOOKUP_MODE_TENANT_BY_SLUG`], set the
    /// active lookup GUC to the validated key, and explicitly clear the inactive lookup GUC to
    /// `''` so stale transaction-local values fail closed.
    #[must_use]
    pub const fn required_gucs(self) -> &'static [ResolverContextGucStatement] {
        match self {
            Self::TenantDiscovery => &[
                ResolverContextGucStatement::LookupMode,
                ResolverContextGucStatement::TenantId,
                ResolverContextGucStatement::TenantSlug,
            ],
            Self::PrincipalBinding => &[
                ResolverContextGucStatement::TenantId,
                ResolverContextGucStatement::PrincipalId,
                ResolverContextGucStatement::PrincipalIssuer,
                ResolverContextGucStatement::PrincipalSubject,
            ],
            Self::DelegationByGrantorAndId => &[
                ResolverContextGucStatement::TenantId,
                ResolverContextGucStatement::DelegationId,
            ],
        }
    }
}

/// Validated, self-contained normative PostgreSQL read-only RLS DDL bundle for a dedicated
/// pre-resolution discovery resolver role on a schema-qualified table.
///
/// Generates the exact table-activation, owner-hardening, privilege-restriction, and read-only
/// policy statements in safe order:
///
/// 1. `ALTER TABLE "<schema>"."<table>" ENABLE ROW LEVEL SECURITY;`
/// 2. `ALTER TABLE "<schema>"."<table>" FORCE ROW LEVEL SECURITY;`
/// 3. `REVOKE ALL ON TABLE "<schema>"."<table>" FROM "<resolver_role>";`
/// 4. `GRANT SELECT ON TABLE "<schema>"."<table>" TO "<resolver_role>";`
/// 5. `CREATE POLICY "<restrictive>" ON "<schema>"."<table>" AS RESTRICTIVE FOR SELECT TO "<resolver_role>" USING (<predicate>);`
/// 6. `CREATE POLICY "<permissive>" ON "<schema>"."<table>" AS PERMISSIVE FOR SELECT TO "<resolver_role>" USING (<predicate>);`
///
/// # Security & Role-Disjointness Contract
///
/// 1. Provision `<resolver_role>` as a dedicated **non-owner** database role with
///    `NOSUPERUSER NOBYPASSRLS`.
/// 2. [`Self::new`] verifies that `<resolver_role>` and `<app_role>` have distinct names and are
///    not reserved/predefined PostgreSQL roles. Storage adapters MUST additionally verify runtime
///    catalog disjointness using [`Self::role_disjointness_check_sql`] (confirming both roles
///    exist, neither holds `SUPERUSER`/`BYPASSRLS`, and neither inherits membership in the other)
///    so application-role `AS RESTRICTIVE` policies never silently deny resolver discovery AND
///    resolver `FOR SELECT` policies never widen post-resolution application reads.
/// 3. Install at most one [`ResolverRlsDdl`] bundle per `(schema, table, resolver_role)` (using
///    [`ResolverLookupScope::TenantDiscovery`] for the tenants table) and verify cross-bundle
///    policy-name uniqueness with [`validate_table_policy_uniqueness`].
/// 4. Direct table and column grants on `<resolver_role>` are stripped by `REVOKE ALL` followed by
///    read-only `GRANT SELECT`, while generated RLS policies apply exclusively to `FOR SELECT`
///    bound to verified transaction-local lookup GUCs ([`ResolverContextGucStatement`]). Because
///    `REVOKE ALL ... FROM "<resolver_role>"` does not remove effective privileges inherited via
///    `PUBLIC` or another role, [`Self::rls_posture_check_sql`] additionally verifies effective
///    table privileges (`SELECT` only; no `INSERT`, `UPDATE`, `DELETE`, `TRUNCATE`), effective
///    column-level write privileges (`has_any_column_privilege` for `INSERT` and `UPDATE`), absence
///    of any permissive write policy applicable to `<resolver_role>`, and exact deparsed `USING`
///    expressions via `pg_catalog.pg_get_expr`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolverRlsDdl {
    schema: String,
    table: String,
    resolver_role: String,
    app_role: String,
    restrictive_policy_name: String,
    permissive_policy_name: String,
    lookup_scope: ResolverLookupScope,
    enable_rls: String,
    force_rls: String,
    revoke_all: String,
    grant_select: String,
    restrictive_select_policy: String,
    permissive_select_policy: String,
}

impl ResolverRlsDdl {
    /// Construct a validated, self-contained schema-qualified read-only resolver RLS DDL bundle
    /// for `"<schema>"."<table>"` targeting `resolver_role`, verifying that `resolver_role` and
    /// `app_role` have distinct non-reserved names.
    ///
    /// Runtime catalog role-membership disjointness must additionally be verified by storage
    /// adapters via [`Self::role_disjointness_check_sql`].
    ///
    /// # Errors
    ///
    /// Returns [`RlsDdlError::InvalidIdentifier`] if any identifier fails
    /// [`is_canonical_pg_identifier`], [`RlsDdlError::ReservedRoleName`] if `resolver_role` or
    /// `app_role` is a reserved, contextual, or predefined `pg_*` PostgreSQL role,
    /// [`RlsDdlError::OverlappingRoles`] if `resolver_role == app_role`, or
    /// [`RlsDdlError::DuplicatePolicyName`] if `restrictive_policy_name == permissive_policy_name`.
    pub fn new(
        schema: &str,
        table: &str,
        resolver_role: &str,
        app_role: &str,
        restrictive_policy_name: &str,
        permissive_policy_name: &str,
        lookup_scope: ResolverLookupScope,
    ) -> Result<Self, RlsDdlError> {
        if !is_canonical_pg_identifier(schema) {
            return Err(RlsDdlError::InvalidIdentifier { field: "schema" });
        }
        if !is_canonical_pg_identifier(table) {
            return Err(RlsDdlError::InvalidIdentifier { field: "table" });
        }
        if !is_canonical_pg_identifier(resolver_role) {
            return Err(RlsDdlError::InvalidIdentifier {
                field: "resolver_role",
            });
        }
        if is_reserved_pg_role_name(resolver_role) {
            return Err(RlsDdlError::ReservedRoleName);
        }
        if !is_canonical_pg_identifier(app_role) {
            return Err(RlsDdlError::InvalidIdentifier { field: "app_role" });
        }
        if is_reserved_pg_role_name(app_role) {
            return Err(RlsDdlError::ReservedRoleName);
        }
        if resolver_role == app_role {
            return Err(RlsDdlError::OverlappingRoles);
        }
        if !is_canonical_pg_identifier(restrictive_policy_name) {
            return Err(RlsDdlError::InvalidIdentifier {
                field: "restrictive_policy_name",
            });
        }
        if !is_canonical_pg_identifier(permissive_policy_name) {
            return Err(RlsDdlError::InvalidIdentifier {
                field: "permissive_policy_name",
            });
        }
        if restrictive_policy_name == permissive_policy_name {
            return Err(RlsDdlError::DuplicatePolicyName);
        }

        let predicate = lookup_scope.predicate();
        let enable_rls = format!("ALTER TABLE \"{schema}\".\"{table}\" ENABLE ROW LEVEL SECURITY;");
        let force_rls = format!("ALTER TABLE \"{schema}\".\"{table}\" FORCE ROW LEVEL SECURITY;");
        let revoke_all =
            format!("REVOKE ALL ON TABLE \"{schema}\".\"{table}\" FROM \"{resolver_role}\";");
        let grant_select =
            format!("GRANT SELECT ON TABLE \"{schema}\".\"{table}\" TO \"{resolver_role}\";");
        let restrictive_select_policy = format!(
            "CREATE POLICY \"{restrictive_policy_name}\" ON \"{schema}\".\"{table}\" AS RESTRICTIVE FOR SELECT TO \"{resolver_role}\" USING ({predicate});"
        );
        let permissive_select_policy = format!(
            "CREATE POLICY \"{permissive_policy_name}\" ON \"{schema}\".\"{table}\" AS PERMISSIVE FOR SELECT TO \"{resolver_role}\" USING ({predicate});"
        );

        Ok(Self {
            schema: schema.to_owned(),
            table: table.to_owned(),
            resolver_role: resolver_role.to_owned(),
            app_role: app_role.to_owned(),
            restrictive_policy_name: restrictive_policy_name.to_owned(),
            permissive_policy_name: permissive_policy_name.to_owned(),
            lookup_scope,
            enable_rls,
            force_rls,
            revoke_all,
            grant_select,
            restrictive_select_policy,
            permissive_select_policy,
        })
    }

    /// Return the validated PostgreSQL schema name.
    #[must_use]
    pub fn schema(&self) -> &str {
        &self.schema
    }

    /// Return the validated table name.
    #[must_use]
    pub fn table(&self) -> &str {
        &self.table
    }

    /// Return the validated non-owner `NOSUPERUSER NOBYPASSRLS` resolver role name.
    #[must_use]
    pub fn resolver_role(&self) -> &str {
        &self.resolver_role
    }

    /// Return the distinct application role name checked during DDL construction.
    #[must_use]
    pub fn app_role(&self) -> &str {
        &self.app_role
    }

    /// Return the validated restrictive policy identifier.
    #[must_use]
    pub fn restrictive_policy_name(&self) -> &str {
        &self.restrictive_policy_name
    }

    /// Return the validated permissive policy identifier.
    #[must_use]
    pub fn permissive_policy_name(&self) -> &str {
        &self.permissive_policy_name
    }

    /// Return the pre-resolution lookup scope enforced by this policy bundle.
    #[must_use]
    pub const fn lookup_scope(&self) -> ResolverLookupScope {
        self.lookup_scope
    }

    /// Return the `ALTER TABLE ... ENABLE ROW LEVEL SECURITY;` statement.
    #[must_use]
    pub fn enable_rls(&self) -> &str {
        &self.enable_rls
    }

    /// Return the `ALTER TABLE ... FORCE ROW LEVEL SECURITY;` statement.
    #[must_use]
    pub fn force_rls(&self) -> &str {
        &self.force_rls
    }

    /// Return the `REVOKE ALL ON TABLE ... FROM "<resolver_role>";` statement.
    #[must_use]
    pub fn revoke_all(&self) -> &str {
        &self.revoke_all
    }

    /// Return the read-only `GRANT SELECT ON TABLE ... TO "<resolver_role>";` statement.
    #[must_use]
    pub fn grant_select(&self) -> &str {
        &self.grant_select
    }

    /// Return the `AS RESTRICTIVE FOR SELECT` policy bound to [`ResolverLookupScope::predicate`].
    #[must_use]
    pub fn restrictive_select_policy(&self) -> &str {
        &self.restrictive_select_policy
    }

    /// Return the paired `AS PERMISSIVE FOR SELECT` policy bound to
    /// [`ResolverLookupScope::predicate`].
    #[must_use]
    pub fn permissive_select_policy(&self) -> &str {
        &self.permissive_select_policy
    }

    /// Return a fail-closed PostgreSQL catalog verification query confirming **role and table
    /// ownership posture only**:
    /// - both [`Self::resolver_role`] and [`Self::app_role`] exist in `pg_catalog.pg_roles`,
    /// - the schema-qualified protected table (`schema.table`, `c.relkind = 'r' AND NOT
    ///   c.relispartition`) exists in `pg_catalog.pg_class`,
    /// - neither role directly holds `SUPERUSER`, `BYPASSRLS`, `CREATEROLE`, `CREATEDB`, or
    ///   `REPLICATION` (provision both with
    ///   `NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB NOREPLICATION`),
    /// - neither role holds direct or indirect membership (`pg_catalog.pg_has_role(..., 'MEMBER')`)
    ///   in the other role or in any role holding `rolsuper`, `rolbypassrls`, `rolcreaterole`,
    ///   `rolcreatedb`, or `rolreplication`, and
    /// - neither role owns the protected table (`pg_class.relowner`) or its containing schema
    ///   (`pg_namespace.nspowner`), nor holds direct or indirect membership in either owner role,
    ///   and
    /// - `"<schema>"."<table>"` is a non-partitioned regular table (`c.relkind = 'r' AND NOT
    ///   c.relispartition`); partitioned parents (`relkind = 'p'`) and child partitions
    ///   (`relispartition = true`) are rejected fail-closed,
    /// - `pg_catalog.pg_db_role_setting` contains zero `munio.*` defaults (including empty-string
    ///   defaults) scoped cluster-wide (`setdatabase = 0`) or to `current_database()` for all
    ///   roles (`setrole = 0`), [`Self::resolver_role`], [`Self::app_role`], or any role connected
    ///   to either role via `MEMBER` reachability in either direction,
    /// - `pg_catalog.current_setting('<guc>', true)` evaluates to unset or empty (`''`) in the
    ///   executing session for every canonical GUC in [`ContextGucStatement::ALL`] and
    ///   [`ResolverContextGucStatement::ALL`] (catching `ALTER SYSTEM`, `postgresql.conf`, startup
    ///   options, and leaked session-scoped `SET munio.*` values when visible in the executing
    ///   session despite PostgreSQL's `GUC_NO_SHOW_ALL` hiding of unregistered custom placeholder
    ///   variables from `pg_catalog.pg_settings`; protection across other pooled connections also
    ///   depends on the prescribed pool reset and transaction-local binding of every canonical GUC,
    ///   with an optional per-checkout canonical-GUC check for additional validation), and
    /// - `pg_catalog.pg_settings` contains zero active, server-default, or non-`default`-source
    ///   `munio.*` GUC settings (execute on an unbound connection outside any active tenant or
    ///   resolver transaction).
    ///
    /// **Important:** This query checks role disjointness, ownership, and session-default posture
    /// ONLY; it does NOT check `relrowsecurity`, `relforcerowsecurity`, table privilege
    /// restriction, or expected `pg_policy` rows, and MUST NOT be used as the sole RLS deployment
    /// check. Use [`Self::rls_posture_check_sql`] for complete deployment verification.
    ///
    /// Role and relation OIDs are joined from `pg_catalog` and wrapped in `COALESCE(..., false)`
    /// so missing roles or tables evaluate deterministically to `false` rather than raising a
    /// role-lookup error.
    #[must_use]
    pub fn role_disjointness_check_sql(&self) -> String {
        let db_role_defaults_absent = pg_db_role_setting_absence_sql(
            "pg_catalog.pg_has_role(r.oid, sr.oid, 'MEMBER') OR pg_catalog.pg_has_role(sr.oid, r.oid, 'MEMBER') OR pg_catalog.pg_has_role(a.oid, sr.oid, 'MEMBER') OR pg_catalog.pg_has_role(sr.oid, a.oid, 'MEMBER')",
        );
        let current_gucs_absent = pg_current_munio_guc_absence_sql();
        format!(
            "SELECT COALESCE((SELECT NOT r.rolsuper AND NOT r.rolbypassrls AND NOT r.rolcreaterole AND NOT r.rolcreatedb AND NOT r.rolreplication AND NOT a.rolsuper AND NOT a.rolbypassrls AND NOT a.rolcreaterole AND NOT a.rolcreatedb AND NOT a.rolreplication AND NOT pg_catalog.pg_has_role(r.oid, a.oid, 'MEMBER') AND NOT pg_catalog.pg_has_role(a.oid, r.oid, 'MEMBER') AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles p WHERE (p.rolsuper OR p.rolbypassrls OR p.rolcreaterole OR p.rolcreatedb OR p.rolreplication) AND (pg_catalog.pg_has_role(r.oid, p.oid, 'MEMBER') OR pg_catalog.pg_has_role(a.oid, p.oid, 'MEMBER'))) AND {db_role_defaults_absent} AND {current_gucs_absent} AND {PG_SETTINGS_ABSENCE_SQL} AND c.relowner <> r.oid AND c.relowner <> a.oid AND NOT pg_catalog.pg_has_role(r.oid, c.relowner, 'MEMBER') AND NOT pg_catalog.pg_has_role(a.oid, c.relowner, 'MEMBER') AND n.nspowner <> r.oid AND n.nspowner <> a.oid AND NOT pg_catalog.pg_has_role(r.oid, n.nspowner, 'MEMBER') AND NOT pg_catalog.pg_has_role(a.oid, n.nspowner, 'MEMBER') FROM pg_catalog.pg_roles r JOIN pg_catalog.pg_roles a ON a.rolname = '{a}' JOIN pg_catalog.pg_database d ON d.datname = pg_catalog.current_database() JOIN pg_catalog.pg_namespace n ON n.nspname = '{s}' JOIN pg_catalog.pg_class c ON c.relnamespace = n.oid AND c.relname = '{t}' AND c.relkind = 'r' AND NOT c.relispartition WHERE r.rolname = '{r}'), false) AS role_posture_valid;",
            r = self.resolver_role,
            a = self.app_role,
            s = self.schema,
            t = self.table,
        )
    }

    /// Return the expected PostgreSQL `pg_catalog.pg_get_expr(polqual, polrelid)` normalized
    /// predicate for [`Self::lookup_scope`] attested by [`Self::rls_posture_check_sql`].
    #[must_use]
    pub const fn expected_pg_normalized_predicate(&self) -> &'static str {
        self.lookup_scope.pg_normalized_predicate()
    }

    /// Return a fail-closed PostgreSQL catalog verification query checking **complete resolver RLS
    /// deployment posture** on `"<schema>"."<table>"`:
    /// - every role disjointness, privilege, session-default (`pg_catalog.pg_db_role_setting`,
    ///   executing-session `pg_catalog.current_setting('<guc>', true)` across all canonical
    ///   `munio.*` GUCs, and `pg_catalog.pg_settings`), non-partitioned regular table
    ///   (`c.relkind = 'r' AND NOT c.relispartition`), and non-owner invariant (table and schema
    ///   ownership) checked by [`Self::role_disjointness_check_sql`] (protection across other
    ///   pooled connections also depends on the prescribed pool reset and transaction-local binding
    ///   of every canonical GUC, with an optional per-checkout canonical-GUC check for additional
    ///   validation),
    /// - neither `PUBLIC`, [`Self::resolver_role`], [`Self::app_role`], nor any role reachable via
    ///   `MEMBER` from either role holds `CREATE` privilege on the containing schema `"<schema>"`
    ///   (`pg_catalog.has_schema_privilege(..., n.oid, 'CREATE')`), preventing schema-level object
    ///   shadowing or privilege escalation while permitting least-privilege `USAGE`,
    /// - `c.relrowsecurity = true` (`ENABLE ROW LEVEL SECURITY`) and
    ///   `c.relforcerowsecurity = true` (`FORCE ROW LEVEL SECURITY`),
    /// - `PUBLIC` holds zero table or column privileges on `"<schema>"."<table>"`,
    /// - no alternate role `p` (`p.oid <> r.oid`) reachable via membership from
    ///   [`Self::resolver_role`] holds any table or column privilege on `"<schema>"."<table>"`,
    /// - strictly read-only effective table AND column privileges for [`Self::resolver_role`]
    ///   (covering direct grants, `PUBLIC`, and inherited roles: table `SELECT` granted; table
    ///   `INSERT`, `UPDATE`, `DELETE`, `TRUNCATE`, `REFERENCES`, `TRIGGER` denied; column-level
    ///   `INSERT`, `UPDATE`, and `REFERENCES` denied via `pg_catalog.has_any_column_privilege`),
    /// - absence of any unexpected `pg_policy` row (`polname NOT IN (restrictive, permissive)`)
    ///   applicable to [`Self::resolver_role`] directly, via `PUBLIC` (`0::oid = ANY(polroles)`),
    ///   or via any inherited role membership (rejecting both extra permissive read/write policies
    ///   and policy drift while permitting disjoint tenant policies scoped exclusively to
    ///   [`Self::app_role`]), and
    /// - `pg_catalog.pg_policy` rows for both [`Self::restrictive_policy_name`]
    ///   (`NOT polpermissive`, `polcmd = 'r'`) and [`Self::permissive_policy_name`]
    ///   (`polpermissive`, `polcmd = 'r'`) targeting exclusively [`Self::resolver_role`] with
    ///   `polwithcheck IS NULL` and deparsed `USING` predicate
    ///   (`pg_catalog.pg_get_expr(pol.polqual, pol.polrelid)`) equal to
    ///   [`Self::expected_pg_normalized_predicate`].
    ///
    /// Live PostgreSQL execution of the generated DDL and this posture check (including direct,
    /// `PUBLIC`, inherited grant, and session-default negative cases plus default-free fresh
    /// session positive controls across PostgreSQL 15, 16, 17, 18, and 19) is exercised by the
    /// `munio-tenancy` live PostgreSQL conformance suite (`pg_rls_conformance`) and MUST also be
    /// executed by storage adapters on an unbound connection at startup/migration, failing closed
    /// unless `rls_posture_valid` evaluates to `true`.
    #[must_use]
    pub fn rls_posture_check_sql(&self) -> String {
        let expected_expr = sql_escape_single_quotes(self.expected_pg_normalized_predicate());
        let db_role_defaults_absent = pg_db_role_setting_absence_sql(
            "pg_catalog.pg_has_role(r.oid, sr.oid, 'MEMBER') OR pg_catalog.pg_has_role(sr.oid, r.oid, 'MEMBER') OR pg_catalog.pg_has_role(a.oid, sr.oid, 'MEMBER') OR pg_catalog.pg_has_role(sr.oid, a.oid, 'MEMBER')",
        );
        let current_gucs_absent = pg_current_munio_guc_absence_sql();
        format!(
            "SELECT COALESCE((SELECT NOT r.rolsuper AND NOT r.rolbypassrls AND NOT r.rolcreaterole AND NOT r.rolcreatedb AND NOT r.rolreplication AND NOT a.rolsuper AND NOT a.rolbypassrls AND NOT a.rolcreaterole AND NOT a.rolcreatedb AND NOT a.rolreplication AND NOT pg_catalog.pg_has_role(r.oid, a.oid, 'MEMBER') AND NOT pg_catalog.pg_has_role(a.oid, r.oid, 'MEMBER') AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles p WHERE (p.rolsuper OR p.rolbypassrls OR p.rolcreaterole OR p.rolcreatedb OR p.rolreplication) AND (pg_catalog.pg_has_role(r.oid, p.oid, 'MEMBER') OR pg_catalog.pg_has_role(a.oid, p.oid, 'MEMBER'))) AND {db_role_defaults_absent} AND {current_gucs_absent} AND {PG_SETTINGS_ABSENCE_SQL} AND c.relowner <> r.oid AND c.relowner <> a.oid AND NOT pg_catalog.pg_has_role(r.oid, c.relowner, 'MEMBER') AND NOT pg_catalog.pg_has_role(a.oid, c.relowner, 'MEMBER') AND n.nspowner <> r.oid AND n.nspowner <> a.oid AND NOT pg_catalog.pg_has_role(r.oid, n.nspowner, 'MEMBER') AND NOT pg_catalog.pg_has_role(a.oid, n.nspowner, 'MEMBER') AND NOT pg_catalog.has_schema_privilege('public', n.oid, 'CREATE') AND NOT pg_catalog.has_schema_privilege(r.oid, n.oid, 'CREATE') AND NOT pg_catalog.has_schema_privilege(a.oid, n.oid, 'CREATE') AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles p WHERE (p.oid <> r.oid AND pg_catalog.pg_has_role(r.oid, p.oid, 'MEMBER') OR p.oid <> a.oid AND pg_catalog.pg_has_role(a.oid, p.oid, 'MEMBER')) AND pg_catalog.has_schema_privilege(p.oid, n.oid, 'CREATE')) AND c.relrowsecurity AND c.relforcerowsecurity AND NOT pg_catalog.has_table_privilege('public', c.oid, 'SELECT') AND NOT pg_catalog.has_table_privilege('public', c.oid, 'INSERT') AND NOT pg_catalog.has_table_privilege('public', c.oid, 'UPDATE') AND NOT pg_catalog.has_table_privilege('public', c.oid, 'DELETE') AND NOT pg_catalog.has_table_privilege('public', c.oid, 'TRUNCATE') AND NOT pg_catalog.has_table_privilege('public', c.oid, 'REFERENCES') AND NOT pg_catalog.has_table_privilege('public', c.oid, 'TRIGGER') AND NOT pg_catalog.has_any_column_privilege('public', c.oid, 'SELECT') AND NOT pg_catalog.has_any_column_privilege('public', c.oid, 'INSERT') AND NOT pg_catalog.has_any_column_privilege('public', c.oid, 'UPDATE') AND NOT pg_catalog.has_any_column_privilege('public', c.oid, 'REFERENCES') AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles p WHERE p.oid <> r.oid AND pg_catalog.pg_has_role(r.oid, p.oid, 'MEMBER') AND (pg_catalog.has_table_privilege(p.oid, c.oid, 'SELECT') OR pg_catalog.has_table_privilege(p.oid, c.oid, 'INSERT') OR pg_catalog.has_table_privilege(p.oid, c.oid, 'UPDATE') OR pg_catalog.has_table_privilege(p.oid, c.oid, 'DELETE') OR pg_catalog.has_table_privilege(p.oid, c.oid, 'TRUNCATE') OR pg_catalog.has_table_privilege(p.oid, c.oid, 'REFERENCES') OR pg_catalog.has_table_privilege(p.oid, c.oid, 'TRIGGER') OR pg_catalog.has_any_column_privilege(p.oid, c.oid, 'SELECT') OR pg_catalog.has_any_column_privilege(p.oid, c.oid, 'INSERT') OR pg_catalog.has_any_column_privilege(p.oid, c.oid, 'UPDATE') OR pg_catalog.has_any_column_privilege(p.oid, c.oid, 'REFERENCES'))) AND pg_catalog.has_table_privilege(r.oid, c.oid, 'SELECT') AND NOT pg_catalog.has_table_privilege(r.oid, c.oid, 'INSERT') AND NOT pg_catalog.has_table_privilege(r.oid, c.oid, 'UPDATE') AND NOT pg_catalog.has_table_privilege(r.oid, c.oid, 'DELETE') AND NOT pg_catalog.has_table_privilege(r.oid, c.oid, 'TRUNCATE') AND NOT pg_catalog.has_table_privilege(r.oid, c.oid, 'REFERENCES') AND NOT pg_catalog.has_table_privilege(r.oid, c.oid, 'TRIGGER') AND NOT pg_catalog.has_any_column_privilege(r.oid, c.oid, 'INSERT') AND NOT pg_catalog.has_any_column_privilege(r.oid, c.oid, 'UPDATE') AND NOT pg_catalog.has_any_column_privilege(r.oid, c.oid, 'REFERENCES') AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_policy xpol WHERE xpol.polrelid = c.oid AND xpol.polname NOT IN ('{rp}', '{pp}') AND (0::oid = ANY(xpol.polroles) OR EXISTS (SELECT 1 FROM unnest(xpol.polroles) AS pr(role_oid) WHERE pg_catalog.pg_has_role(r.oid, pr.role_oid, 'MEMBER')))) AND EXISTS (SELECT 1 FROM pg_catalog.pg_policy pol WHERE pol.polrelid = c.oid AND pol.polname = '{rp}' AND NOT pol.polpermissive AND pol.polcmd = 'r' AND pol.polroles = ARRAY[r.oid]::oid[] AND pol.polqual IS NOT NULL AND pg_catalog.pg_get_expr(pol.polqual, pol.polrelid) = '{expr}' AND pol.polwithcheck IS NULL) AND EXISTS (SELECT 1 FROM pg_catalog.pg_policy pol WHERE pol.polrelid = c.oid AND pol.polname = '{pp}' AND pol.polpermissive AND pol.polcmd = 'r' AND pol.polroles = ARRAY[r.oid]::oid[] AND pol.polqual IS NOT NULL AND pg_catalog.pg_get_expr(pol.polqual, pol.polrelid) = '{expr}' AND pol.polwithcheck IS NULL) FROM pg_catalog.pg_roles r JOIN pg_catalog.pg_roles a ON a.rolname = '{a}' JOIN pg_catalog.pg_database d ON d.datname = pg_catalog.current_database() JOIN pg_catalog.pg_namespace n ON n.nspname = '{s}' JOIN pg_catalog.pg_class c ON c.relnamespace = n.oid AND c.relname = '{t}' AND c.relkind = 'r' AND NOT c.relispartition WHERE r.rolname = '{r}'), false) AS rls_posture_valid;",
            r = self.resolver_role,
            a = self.app_role,
            s = self.schema,
            t = self.table,
            rp = self.restrictive_policy_name,
            pp = self.permissive_policy_name,
            expr = expected_expr,
        )
    }

    /// Return all ordered DDL statements required to enforce table RLS and provision read-only
    /// resolver access.
    #[must_use]
    pub fn statements(&self) -> Vec<&str> {
        vec![
            &self.enable_rls,
            &self.force_rls,
            &self.revoke_all,
            &self.grant_select,
            &self.restrictive_select_policy,
            &self.permissive_select_policy,
        ]
    }

    /// Render the ordered resolver DDL statements as a newline-terminated SQL migration script.
    #[must_use]
    pub fn to_sql_script(&self) -> String {
        format!(
            "{}\n{}\n{}\n{}\n{}\n{}\n",
            self.enable_rls,
            self.force_rls,
            self.revoke_all,
            self.grant_select,
            self.restrictive_select_policy,
            self.permissive_select_policy
        )
    }
}

/// Verify that all RLS policy names across a combined set of [`TenantRlsDdl`] and
/// [`ResolverRlsDdl`] bundles are unique per `(schema, table)`.
///
/// PostgreSQL requires policy names on the same table to be unique regardless of target role.
///
/// # Errors
///
/// Returns [`RlsDdlError::DuplicatePolicyName`] if any two policies target the same
/// `(schema, table)` with the same policy name.
pub fn validate_table_policy_uniqueness(
    tenant_ddls: &[&TenantRlsDdl],
    resolver_ddls: &[&ResolverRlsDdl],
) -> Result<(), RlsDdlError> {
    let mut seen: BTreeSet<(&str, &str, &str)> = BTreeSet::new();
    for ddl in tenant_ddls {
        if !seen.insert((ddl.schema(), ddl.table(), ddl.restrictive_policy_name()))
            || !seen.insert((ddl.schema(), ddl.table(), ddl.permissive_policy_name()))
        {
            return Err(RlsDdlError::DuplicatePolicyName);
        }
    }
    for ddl in resolver_ddls {
        if !seen.insert((ddl.schema(), ddl.table(), ddl.restrictive_policy_name()))
            || !seen.insert((ddl.schema(), ddl.table(), ddl.permissive_policy_name()))
        {
            return Err(RlsDdlError::DuplicatePolicyName);
        }
    }
    Ok(())
}

/// Fixed transaction-local PostgreSQL context-binding statements.
///
/// Every variant maps to a compile-time constant `SELECT set_config('<guc>', $1, true)` literal
/// with exactly one bind parameter (`$1`) and transaction-local scope (`true`).
///
/// This enum is the authoritative PostgreSQL realization of the logical
/// [`crate::ids::TenantContextBinding`] contract, extending tenant and principal binding with
/// issuer, subject, delegation, policy revision, request correlation, and recovery generation GUCs
/// required by PostgreSQL row-level security and audit triggers.
///
/// # PostgreSQL RLS Deployment Prerequisites
///
/// Executing these `set_config` statements inside a transaction only enforces tenant isolation when
/// every tenant-owned table also satisfies the full deployment contract generated by
/// [`TenantRlsDdl`] (`ENABLE ROW LEVEL SECURITY`, `FORCE ROW LEVEL SECURITY`, a dedicated
/// non-owner `NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB NOREPLICATION` runtime role, an
/// `AS RESTRICTIVE FOR ALL` policy with both
/// `USING` and explicit `WITH CHECK` bound to [`RLS_RESTRICTIVE_TENANT_PREDICATE`], and paired
/// `AS PERMISSIVE` policies granting intended application access).
///
/// # Principal Attribution & Delegation Contract
///
/// `munio.principal_id` carries a canonical [`crate::ids::PrincipalId`] whose syntax is not
/// globally unique across identity issuers. Principal-based RLS policies and audit triggers MUST
/// attribute identity using the issuer-and-subject-qualified tuple
/// `(munio.principal_issuer, munio.principal_subject)` (optionally paired with
/// `munio.principal_id`), never `munio.principal_id` alone. Policies that must restrict access to
/// direct local tenant principals (excluding delegated cross-tenant MSP sessions) MUST explicitly
/// require `COALESCE(current_setting('munio.delegation_id', true), '') = ''`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum ContextGucStatement {
    /// Bind `munio.tenant_id` to the verified canonical lowercase tenant UUID.
    TenantId,
    /// Bind `munio.principal_id` to the verified canonical principal identifier.
    ///
    /// Not globally unique across issuers; pair with [`Self::PrincipalIssuer`] and
    /// [`Self::PrincipalSubject`] for principal-based policies and audit attribution.
    PrincipalId,
    /// Bind `munio.principal_issuer` to the verified canonical identity issuer identifier.
    PrincipalIssuer,
    /// Bind `munio.principal_subject` to the verified canonical subject identifier within the issuer.
    PrincipalSubject,
    /// Bind `munio.delegation_id` to the verified delegation grant identifier or empty string.
    DelegationId,
    /// Bind `munio.policy_revision` to the control-plane-supplied non-zero policy revision digest.
    ///
    /// Tenant context resolution rejects an all-zero placeholder digest but does not
    /// cryptographically authenticate the policy revision; callers MUST source this value
    /// exclusively from trusted control-plane policy state (never untrusted client input).
    PolicyRevision,
    /// Bind `munio.request_id` to the server-generated canonical request identifier.
    RequestId,
    /// Bind `munio.recovery_generation` to the control-plane-supplied canonical decimal recovery
    /// generation.
    ///
    /// Tenant context resolution copies this value verbatim without external verification; callers
    /// MUST source it exclusively from trusted server/recovery state (never untrusted client input).
    RecoveryGeneration,
}

impl ContextGucStatement {
    /// All normative context-binding statements in canonical binding order.
    ///
    /// Exposed as a slice (`&'static [Self]`) rather than a fixed-length array so adding future
    /// [`ContextGucStatement`] variants remains a non-breaking API evolution.
    pub const ALL: &'static [Self] = &[
        Self::TenantId,
        Self::PrincipalId,
        Self::PrincipalIssuer,
        Self::PrincipalSubject,
        Self::DelegationId,
        Self::PolicyRevision,
        Self::RequestId,
        Self::RecoveryGeneration,
    ];

    /// Return all normative context-binding statements in canonical binding order.
    #[must_use]
    pub const fn all() -> &'static [Self] {
        Self::ALL
    }

    /// Return the fixed literal PostgreSQL custom GUC name for this context dimension.
    #[must_use]
    pub const fn guc_name(self) -> &'static str {
        match self {
            Self::TenantId => "munio.tenant_id",
            Self::PrincipalId => "munio.principal_id",
            Self::PrincipalIssuer => "munio.principal_issuer",
            Self::PrincipalSubject => "munio.principal_subject",
            Self::DelegationId => "munio.delegation_id",
            Self::PolicyRevision => "munio.policy_revision",
            Self::RequestId => "munio.request_id",
            Self::RecoveryGeneration => "munio.recovery_generation",
        }
    }

    /// Return the fixed literal transaction-local `set_config` statement for this context GUC.
    #[must_use]
    pub const fn sql(self) -> &'static str {
        match self {
            Self::TenantId => "SELECT set_config('munio.tenant_id', $1, true)",
            Self::PrincipalId => "SELECT set_config('munio.principal_id', $1, true)",
            Self::PrincipalIssuer => "SELECT set_config('munio.principal_issuer', $1, true)",
            Self::PrincipalSubject => "SELECT set_config('munio.principal_subject', $1, true)",
            Self::DelegationId => "SELECT set_config('munio.delegation_id', $1, true)",
            Self::PolicyRevision => "SELECT set_config('munio.policy_revision', $1, true)",
            Self::RequestId => "SELECT set_config('munio.request_id', $1, true)",
            Self::RecoveryGeneration => "SELECT set_config('munio.recovery_generation', $1, true)",
        }
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;
    use crate::ids::{format_canonical_uuid_bytes, parse_canonical_uuid_bytes};

    const fn is_lower_hex(b: u8) -> bool {
        matches!(b, b'0'..=b'9' | b'a'..=b'f')
    }

    fn is_canonical_uuid_bytes(slice: &[u8]) -> bool {
        if slice.len() != 36 {
            return false;
        }
        let mut i = 0usize;
        while i < 36 {
            if matches!(i, 8 | 13 | 18 | 23) {
                if slice[i] != b'-' {
                    return false;
                }
            } else if !is_lower_hex(slice[i]) {
                return false;
            }
            i += 1;
        }
        true
    }

    #[kani::proof]
    #[kani::unwind(38)]
    #[kani::solver(cadical)]
    fn kani_rls_uuid_canonical() {
        let raw: [u8; 37] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= raw.len());
        let slice = &raw[..len];
        let expected_valid = is_canonical_uuid_bytes(slice);
        let mut accepted = false;
        let mut rejected = false;
        match parse_canonical_uuid_bytes(slice) {
            Ok(bytes) => {
                accepted = true;
                assert!(expected_valid);
                assert_eq!(format_canonical_uuid_bytes(&bytes).as_slice(), slice);
            }
            Err(TenantIdError::InvalidFormat) => {
                rejected = true;
                assert!(!expected_valid);
            }
        }
        kani::cover!(accepted);
        kani::cover!(rejected);
    }

    fn assert_valid_munio_set_config(guc: &str, sql: &str) {
        let guc_bytes = guc.as_bytes();
        let prefix = b"munio.";
        assert!(guc_bytes.len() > prefix.len());
        let mut i = 0usize;
        while i < prefix.len() {
            assert_eq!(guc_bytes[i], prefix[i]);
            i += 1;
        }
        while i < guc_bytes.len() {
            assert!(matches!(guc_bytes[i], b'a'..=b'z' | b'0'..=b'9' | b'_'));
            i += 1;
        }
        let sql_prefix = b"SELECT set_config('";
        let sql_suffix = b"', $1, true)";
        let sql_bytes = sql.as_bytes();
        assert_eq!(
            sql_bytes.len(),
            sql_prefix.len() + guc_bytes.len() + sql_suffix.len()
        );
        let mut j = 0usize;
        while j < sql_prefix.len() {
            assert_eq!(sql_bytes[j], sql_prefix[j]);
            j += 1;
        }
        let mut k = 0usize;
        while k < guc_bytes.len() {
            assert_eq!(sql_bytes[sql_prefix.len() + k], guc_bytes[k]);
            k += 1;
        }
        let mut m = 0usize;
        while m < sql_suffix.len() {
            assert_eq!(
                sql_bytes[sql_prefix.len() + guc_bytes.len() + m],
                sql_suffix[m]
            );
            m += 1;
        }
    }

    fn str_eq_bytes(left: &str, right: &str) -> bool {
        let lb = left.as_bytes();
        let rb = right.as_bytes();
        if lb.len() != rb.len() {
            return false;
        }
        let mut i = 0usize;
        while i < lb.len() {
            if lb[i] != rb[i] {
                return false;
            }
            i += 1;
        }
        true
    }

    fn guc_register_entry(index: usize) -> (&'static str, &'static str) {
        let app_len = ContextGucStatement::ALL.len();
        if index < app_len {
            let stmt = ContextGucStatement::ALL[index];
            (stmt.guc_name(), stmt.sql())
        } else {
            let r_stmt = ResolverContextGucStatement::ALL[index - app_len];
            (r_stmt.guc_name(), r_stmt.sql())
        }
    }

    #[kani::proof]
    #[kani::unwind(66)]
    #[kani::solver(cadical)]
    fn kani_rls_statement_fixed() {
        let total = ContextGucStatement::ALL.len() + ResolverContextGucStatement::ALL.len();
        let app_len = ContextGucStatement::ALL.len();

        // Single symbolic pair over the unified 15-entry register proves structural validity for
        // every application and resolver statement, pairwise distinctness within each enum, AND
        // strict cross-enum disjointness without a 4-way Cartesian product.
        let a: usize = kani::any();
        kani::assume(a < total);
        let (guc_a, sql_a) = guc_register_entry(a);
        assert_valid_munio_set_config(guc_a, sql_a);

        let b: usize = kani::any();
        kani::assume(b < total);
        let (guc_b, sql_b) = guc_register_entry(b);
        assert_eq!(a == b, str_eq_bytes(guc_a, guc_b));
        assert_eq!(a == b, str_eq_bytes(sql_a, sql_b));

        kani::cover!(a == 0);
        kani::cover!(a == app_len - 1);
        kani::cover!(a == app_len);
        kani::cover!(a == total - 1);
        kani::cover!(a < app_len && b >= app_len);
    }

    #[kani::proof]
    #[kani::unwind(38)]
    #[kani::solver(cadical)]
    fn kani_tenant_id_parse_display_roundtrip() {
        let bytes: [u8; 16] = kani::any();
        let formatted = format_canonical_uuid_bytes(&bytes);
        assert!(is_canonical_uuid_bytes(&formatted));
        assert_eq!(parse_canonical_uuid_bytes(&formatted), Ok(bytes));

        let other: [u8; 16] = kani::any();
        let other_formatted = format_canonical_uuid_bytes(&other);
        assert_eq!(bytes == other, formatted == other_formatted);

        kani::cover!(bytes == [0u8; 16]);
        kani::cover!(bytes != [0u8; 16] && bytes != other);
    }

    #[kani::proof]
    #[kani::unwind(20)]
    #[kani::solver(cadical)]
    fn kani_pg_identifier_and_reserved_role_boundaries() {
        let raw: [u8; 8] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= raw.len());
        let slice = &raw[..len];
        let valid = is_canonical_pg_identifier_bytes(slice);
        if len == 0 {
            assert!(!valid);
        }
        if valid {
            assert!(matches!(slice[0], b'a'..=b'z' | b'_'));
            let mut i = 1usize;
            while i < len {
                assert!(matches!(slice[i], b'a'..=b'z' | b'0'..=b'9' | b'_'));
                i += 1;
            }
        }
        kani::cover!(valid);
        kani::cover!(!valid);

        let ch: char = kani::any();
        let mut utf8_buf = [0u8; 4];
        let single_char_str = ch.encode_utf8(&mut utf8_buf);
        assert_eq!(
            is_canonical_pg_identifier(single_char_str),
            matches!(ch, 'a'..='z' | '_')
        );

        let reserved = [
            "public",
            "current_user",
            "current_role",
            "session_user",
            "none",
            "pg_",
            "pg_database_owner",
            "pg_read_all_data",
        ];
        let r_idx: usize = kani::any();
        kani::assume(r_idx < reserved.len());
        assert!(is_reserved_pg_role_name(reserved[r_idx]));
        assert!(!is_reserved_pg_role_name("munio_app"));
        assert!(!is_reserved_pg_role_name("munio_resolver"));
    }

    #[kani::proof]
    #[kani::unwind(66)]
    #[kani::solver(cadical)]
    fn kani_pg_identifier_length_boundaries() {
        assert!(!is_canonical_pg_identifier_bytes(&[]));
        let mut buf = [b'a'; 64];
        let pos: usize = kani::any();
        kani::assume(pos < buf.len());
        let b: u8 = kani::any();
        buf[pos] = b;

        // 64 bytes always exceeds MAX_PG_IDENTIFIER_LEN (63).
        assert!(!is_canonical_pg_identifier_bytes(&buf));

        // 63 bytes is accepted iff the single perturbed byte at `pos` (when inside 0..63)
        // satisfies the positional character class.
        let valid_63 = is_canonical_pg_identifier_bytes(&buf[..MAX_PG_IDENTIFIER_LEN]);
        let expected_63 = if pos >= MAX_PG_IDENTIFIER_LEN {
            true
        } else if pos == 0 {
            matches!(b, b'a'..=b'z' | b'_')
        } else {
            matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_')
        };
        assert_eq!(valid_63, expected_63);
        kani::cover!(valid_63);
        kani::cover!(!valid_63);
    }
}

#[cfg(test)]
mod tests {
    use alloc::collections::BTreeSet;
    use alloc::format;

    use super::*;

    #[test]
    fn context_guc_statements_match_normative_register() {
        let expected = [
            (
                ContextGucStatement::TenantId,
                "munio.tenant_id",
                "SELECT set_config('munio.tenant_id', $1, true)",
            ),
            (
                ContextGucStatement::PrincipalId,
                "munio.principal_id",
                "SELECT set_config('munio.principal_id', $1, true)",
            ),
            (
                ContextGucStatement::PrincipalIssuer,
                "munio.principal_issuer",
                "SELECT set_config('munio.principal_issuer', $1, true)",
            ),
            (
                ContextGucStatement::PrincipalSubject,
                "munio.principal_subject",
                "SELECT set_config('munio.principal_subject', $1, true)",
            ),
            (
                ContextGucStatement::DelegationId,
                "munio.delegation_id",
                "SELECT set_config('munio.delegation_id', $1, true)",
            ),
            (
                ContextGucStatement::PolicyRevision,
                "munio.policy_revision",
                "SELECT set_config('munio.policy_revision', $1, true)",
            ),
            (
                ContextGucStatement::RequestId,
                "munio.request_id",
                "SELECT set_config('munio.request_id', $1, true)",
            ),
            (
                ContextGucStatement::RecoveryGeneration,
                "munio.recovery_generation",
                "SELECT set_config('munio.recovery_generation', $1, true)",
            ),
        ];

        assert_eq!(ContextGucStatement::all().len(), expected.len());
        let mut seen_gucs = BTreeSet::new();
        let mut seen_sql = BTreeSet::new();
        for (idx, (variant, guc, sql)) in expected.iter().enumerate() {
            assert_eq!(ContextGucStatement::all()[idx], *variant);
            assert_eq!(variant.guc_name(), *guc);
            assert_eq!(variant.sql(), *sql);
            assert!(!variant.sql().contains("$2"));
            assert!(seen_gucs.insert(*guc));
            assert!(seen_sql.insert(*sql));
        }
        assert_eq!(
            RLS_RESTRICTIVE_TENANT_PREDICATE,
            "tenant_id = NULLIF(current_setting('munio.tenant_id', true), '')::uuid"
        );
    }

    #[test]
    fn tenant_id_roundtrips_16_bytes_ordering_hashing_and_display() -> Result<(), TenantIdError> {
        let a = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789ab")?;
        let a2 = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789ab")?;
        let b = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789ac")?;
        assert_eq!(a, a2);
        assert_ne!(a, b);
        assert!(a < b);
        assert_eq!(a.partial_cmp(&b), Some(core::cmp::Ordering::Less));
        assert_eq!(
            *a.as_bytes(),
            [
                0x01, 0x93, 0xa8, 0xb2, 0x7c, 0x4d, 0x7e, 0x01, 0x8a, 0x9b, 0x01, 0x23, 0x45, 0x67,
                0x89, 0xab
            ]
        );
        assert_eq!(format!("{a}"), "0193a8b2-7c4d-7e01-8a9b-0123456789ab");
        assert_eq!(
            format!("{}", TenantId::nil()),
            "00000000-0000-0000-0000-000000000000"
        );

        let mut set = BTreeSet::new();
        assert!(set.insert(a.clone()));
        assert!(!set.insert(a2));
        assert!(set.insert(b));
        assert_eq!(set.len(), 2);

        // Reject uppercase hex in both nibbles, NULL-like, empty, and over-long inputs.
        for bad in [
            "",
            "null",
            "NULL",
            "0193a8b2-7c4d-7e01-8a9b-0123456789aB",
            "0193a8b2-7c4d-7e01-8a9b-0123456789Ab",
            "0193a8b2-7c4d-7e01-8a9b-0123456789ab0",
            "0193a8b2-7c4d-7e01-8a9b-0123456789a",
        ] {
            assert_eq!(TenantId::parse(bad), Err(TenantIdError::InvalidFormat));
        }
        Ok(())
    }

    #[test]
    fn tenant_rls_ddl_emits_exact_normative_statements_and_rejects_invalid_inputs()
    -> Result<(), RlsDdlError> {
        let ddl = TenantRlsDdl::new(
            "munio",
            "org_units",
            "munio_app",
            "org_units_tenant_restrictive",
            "org_units_tenant_access",
        )?;

        assert_eq!(ddl.schema(), "munio");
        assert_eq!(ddl.table(), "org_units");
        assert_eq!(ddl.app_role(), "munio_app");
        assert_eq!(
            ddl.restrictive_policy_name(),
            "org_units_tenant_restrictive"
        );
        assert_eq!(ddl.permissive_policy_name(), "org_units_tenant_access");
        assert_eq!(
            ddl.enable_rls(),
            "ALTER TABLE \"munio\".\"org_units\" ENABLE ROW LEVEL SECURITY;"
        );
        assert_eq!(
            ddl.force_rls(),
            "ALTER TABLE \"munio\".\"org_units\" FORCE ROW LEVEL SECURITY;"
        );
        let expected_restrictive = format!(
            "CREATE POLICY \"org_units_tenant_restrictive\" ON \"munio\".\"org_units\" AS RESTRICTIVE FOR ALL TO \"munio_app\" USING ({RLS_RESTRICTIVE_TENANT_PREDICATE}) WITH CHECK ({RLS_RESTRICTIVE_TENANT_PREDICATE});"
        );
        let expected_permissive = format!(
            "CREATE POLICY \"org_units_tenant_access\" ON \"munio\".\"org_units\" AS PERMISSIVE FOR ALL TO \"munio_app\" USING ({RLS_RESTRICTIVE_TENANT_PREDICATE}) WITH CHECK ({RLS_RESTRICTIVE_TENANT_PREDICATE});"
        );
        assert_eq!(ddl.restrictive_policy(), expected_restrictive);
        assert_eq!(ddl.permissive_policy(), expected_permissive);
        assert_eq!(
            ddl.statements(),
            vec![
                ddl.enable_rls(),
                ddl.force_rls(),
                ddl.restrictive_policy(),
                ddl.permissive_policy(),
            ]
        );
        assert_eq!(
            ddl.to_sql_script(),
            format!(
                "{}\n{}\n{}\n{}\n",
                ddl.enable_rls(),
                ddl.force_rls(),
                expected_restrictive,
                expected_permissive
            )
        );

        // SQL keywords (e.g. `from`, `user`, `order`, `select`) are safely double-quoted in every clause.
        let keyword_ddl = TenantRlsDdl::new("from", "user", "order", "select", "table")?;
        assert_eq!(
            keyword_ddl.enable_rls(),
            "ALTER TABLE \"from\".\"user\" ENABLE ROW LEVEL SECURITY;"
        );
        assert_eq!(
            keyword_ddl.force_rls(),
            "ALTER TABLE \"from\".\"user\" FORCE ROW LEVEL SECURITY;"
        );
        assert!(keyword_ddl.restrictive_policy().starts_with(
            "CREATE POLICY \"select\" ON \"from\".\"user\" AS RESTRICTIVE FOR ALL TO \"order\" USING ("
        ));
        assert!(keyword_ddl.permissive_policy().starts_with(
            "CREATE POLICY \"table\" ON \"from\".\"user\" AS PERMISSIVE FOR ALL TO \"order\" USING ("
        ));

        // Reserved, contextual, and predefined `pg_*` PostgreSQL roles are explicitly rejected.
        for reserved_role in [
            "public",
            "current_user",
            "current_role",
            "session_user",
            "none",
            "pg_",
            "pg_database_owner",
            "pg_read_all_data",
            "pg_write_all_data",
        ] {
            assert!(is_reserved_pg_role_name(reserved_role));
            assert_eq!(
                TenantRlsDdl::new("munio", "org_units", reserved_role, "p_r", "p_p"),
                Err(RlsDdlError::ReservedRoleName)
            );
        }
        assert!(!is_reserved_pg_role_name("munio_app"));
        assert!(!is_reserved_pg_role_name("app_pg_reader"));
        assert!(format!("{}", RlsDdlError::ReservedRoleName).contains("pg_*"));

        // Max valid PostgreSQL identifier length (63 bytes) and leading underscore are accepted.
        let max_ident = "_".to_owned() + &"a".repeat(MAX_PG_IDENTIFIER_LEN - 1);
        assert!(is_canonical_pg_identifier(&max_ident));
        assert!(
            TenantRlsDdl::new(&max_ident, &max_ident, "munio_app", "p_restrict", "p_allow").is_ok()
        );

        // Over-long (64 bytes), empty, uppercase, leading digit, and SQL-injection characters fail.
        let too_long = "a".repeat(MAX_PG_IDENTIFIER_LEN + 1);
        for bad in [
            "",
            "1table",
            "OrgUnits",
            "org-units",
            "org_units; DROP TABLE tenants;--",
            "org_units\" --",
            "public.org_units",
            too_long.as_str(),
        ] {
            assert!(!is_canonical_pg_identifier(bad));
            assert_eq!(
                TenantRlsDdl::new(bad, "org_units", "munio_app", "p_r", "p_p"),
                Err(RlsDdlError::InvalidIdentifier { field: "schema" })
            );
            assert_eq!(
                TenantRlsDdl::new("munio", bad, "munio_app", "p_r", "p_p"),
                Err(RlsDdlError::InvalidIdentifier { field: "table" })
            );
            assert_eq!(
                TenantRlsDdl::new("munio", "org_units", bad, "p_r", "p_p"),
                Err(RlsDdlError::InvalidIdentifier { field: "app_role" })
            );
            assert_eq!(
                TenantRlsDdl::new("munio", "org_units", "munio_app", bad, "p_p"),
                Err(RlsDdlError::InvalidIdentifier {
                    field: "restrictive_policy_name"
                })
            );
            assert_eq!(
                TenantRlsDdl::new("munio", "org_units", "munio_app", "p_r", bad),
                Err(RlsDdlError::InvalidIdentifier {
                    field: "permissive_policy_name"
                })
            );
        }

        assert_eq!(
            TenantRlsDdl::new(
                "munio",
                "org_units",
                "munio_app",
                "same_policy",
                "same_policy"
            ),
            Err(RlsDdlError::DuplicatePolicyName)
        );
        assert!(format!("{}", RlsDdlError::InvalidIdentifier { field: "table" }).contains("table"));
        assert!(format!("{}", RlsDdlError::DuplicatePolicyName).contains("distinct"));
        assert!(format!("{}", RlsDdlError::OverlappingRoles).contains("distinct"));
        Ok(())
    }

    #[test]
    fn resolver_rls_ddl_and_gucs_enforce_read_only_scoped_disjoint_role_contract()
    -> Result<(), RlsDdlError> {
        let expected_gucs = [
            (
                ResolverContextGucStatement::LookupMode,
                "munio.resolver_lookup_mode",
                "SELECT set_config('munio.resolver_lookup_mode', $1, true)",
            ),
            (
                ResolverContextGucStatement::TenantId,
                "munio.resolver_tenant_id",
                "SELECT set_config('munio.resolver_tenant_id', $1, true)",
            ),
            (
                ResolverContextGucStatement::TenantSlug,
                "munio.resolver_tenant_slug",
                "SELECT set_config('munio.resolver_tenant_slug', $1, true)",
            ),
            (
                ResolverContextGucStatement::PrincipalId,
                "munio.resolver_principal_id",
                "SELECT set_config('munio.resolver_principal_id', $1, true)",
            ),
            (
                ResolverContextGucStatement::PrincipalIssuer,
                "munio.resolver_principal_issuer",
                "SELECT set_config('munio.resolver_principal_issuer', $1, true)",
            ),
            (
                ResolverContextGucStatement::PrincipalSubject,
                "munio.resolver_principal_subject",
                "SELECT set_config('munio.resolver_principal_subject', $1, true)",
            ),
            (
                ResolverContextGucStatement::DelegationId,
                "munio.resolver_delegation_id",
                "SELECT set_config('munio.resolver_delegation_id', $1, true)",
            ),
        ];
        assert_eq!(
            ResolverContextGucStatement::all().len(),
            expected_gucs.len()
        );
        for (idx, (variant, guc, sql)) in expected_gucs.iter().enumerate() {
            assert_eq!(ResolverContextGucStatement::all()[idx], *variant);
            assert_eq!(variant.guc_name(), *guc);
            assert_eq!(variant.sql(), *sql);
            assert!(!variant.sql().contains("$2"));
        }

        for (scope, expected_pred, expected_req_len) in [
            (
                ResolverLookupScope::TenantDiscovery,
                RLS_RESOLVER_TENANT_DISCOVERY_PREDICATE,
                3usize,
            ),
            (
                ResolverLookupScope::PrincipalBinding,
                RLS_RESOLVER_PRINCIPAL_BINDING_PREDICATE,
                4usize,
            ),
            (
                ResolverLookupScope::DelegationByGrantorAndId,
                RLS_RESOLVER_DELEGATION_PREDICATE,
                2usize,
            ),
        ] {
            assert_eq!(scope.predicate(), expected_pred);
            assert_eq!(scope.required_gucs().len(), expected_req_len);
            let ddl = ResolverRlsDdl::new(
                "munio",
                "tenants",
                "munio_resolver",
                "munio_app",
                "tenants_resolver_restrictive",
                "tenants_resolver_select",
                scope,
            )?;
            assert_eq!(ddl.schema(), "munio");
            assert_eq!(ddl.table(), "tenants");
            assert_eq!(ddl.resolver_role(), "munio_resolver");
            assert_eq!(ddl.app_role(), "munio_app");
            assert_eq!(
                ddl.restrictive_policy_name(),
                "tenants_resolver_restrictive"
            );
            assert_eq!(ddl.permissive_policy_name(), "tenants_resolver_select");
            assert_eq!(ddl.lookup_scope(), scope);
            assert_eq!(
                ddl.enable_rls(),
                "ALTER TABLE \"munio\".\"tenants\" ENABLE ROW LEVEL SECURITY;"
            );
            assert_eq!(
                ddl.force_rls(),
                "ALTER TABLE \"munio\".\"tenants\" FORCE ROW LEVEL SECURITY;"
            );
            assert_eq!(
                ddl.revoke_all(),
                "REVOKE ALL ON TABLE \"munio\".\"tenants\" FROM \"munio_resolver\";"
            );
            assert_eq!(
                ddl.grant_select(),
                "GRANT SELECT ON TABLE \"munio\".\"tenants\" TO \"munio_resolver\";"
            );
            assert_eq!(
                ddl.restrictive_select_policy(),
                format!(
                    "CREATE POLICY \"tenants_resolver_restrictive\" ON \"munio\".\"tenants\" AS RESTRICTIVE FOR SELECT TO \"munio_resolver\" USING ({expected_pred});"
                )
            );
            assert_eq!(
                ddl.permissive_select_policy(),
                format!(
                    "CREATE POLICY \"tenants_resolver_select\" ON \"munio\".\"tenants\" AS PERMISSIVE FOR SELECT TO \"munio_resolver\" USING ({expected_pred});"
                )
            );
            assert_eq!(
                ddl.role_disjointness_check_sql(),
                "SELECT COALESCE((SELECT NOT r.rolsuper AND NOT r.rolbypassrls AND NOT r.rolcreaterole AND NOT r.rolcreatedb AND NOT r.rolreplication AND NOT a.rolsuper AND NOT a.rolbypassrls AND NOT a.rolcreaterole AND NOT a.rolcreatedb AND NOT a.rolreplication AND NOT pg_catalog.pg_has_role(r.oid, a.oid, 'MEMBER') AND NOT pg_catalog.pg_has_role(a.oid, r.oid, 'MEMBER') AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles p WHERE (p.rolsuper OR p.rolbypassrls OR p.rolcreaterole OR p.rolcreatedb OR p.rolreplication) AND (pg_catalog.pg_has_role(r.oid, p.oid, 'MEMBER') OR pg_catalog.pg_has_role(a.oid, p.oid, 'MEMBER'))) AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_db_role_setting drs WHERE drs.setdatabase IN (0::oid, d.oid) AND (drs.setrole = 0::oid OR EXISTS (SELECT 1 FROM pg_catalog.pg_roles sr WHERE sr.oid = drs.setrole AND (pg_catalog.pg_has_role(r.oid, sr.oid, 'MEMBER') OR pg_catalog.pg_has_role(sr.oid, r.oid, 'MEMBER') OR pg_catalog.pg_has_role(a.oid, sr.oid, 'MEMBER') OR pg_catalog.pg_has_role(sr.oid, a.oid, 'MEMBER')))) AND EXISTS (SELECT 1 FROM pg_catalog.unnest(drs.setconfig) AS cfg(entry) WHERE pg_catalog.btrim(pg_catalog.lower(pg_catalog.split_part(cfg.entry, '=', 1))) LIKE 'munio.%')) AND (COALESCE(pg_catalog.current_setting('munio.tenant_id', true), '') = '' AND COALESCE(pg_catalog.current_setting('munio.principal_id', true), '') = '' AND COALESCE(pg_catalog.current_setting('munio.principal_issuer', true), '') = '' AND COALESCE(pg_catalog.current_setting('munio.principal_subject', true), '') = '' AND COALESCE(pg_catalog.current_setting('munio.delegation_id', true), '') = '' AND COALESCE(pg_catalog.current_setting('munio.policy_revision', true), '') = '' AND COALESCE(pg_catalog.current_setting('munio.request_id', true), '') = '' AND COALESCE(pg_catalog.current_setting('munio.recovery_generation', true), '') = '' AND COALESCE(pg_catalog.current_setting('munio.resolver_lookup_mode', true), '') = '' AND COALESCE(pg_catalog.current_setting('munio.resolver_tenant_id', true), '') = '' AND COALESCE(pg_catalog.current_setting('munio.resolver_tenant_slug', true), '') = '' AND COALESCE(pg_catalog.current_setting('munio.resolver_principal_id', true), '') = '' AND COALESCE(pg_catalog.current_setting('munio.resolver_principal_issuer', true), '') = '' AND COALESCE(pg_catalog.current_setting('munio.resolver_principal_subject', true), '') = '' AND COALESCE(pg_catalog.current_setting('munio.resolver_delegation_id', true), '') = '') AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_settings s WHERE pg_catalog.lower(s.name) LIKE 'munio.%' AND (COALESCE(s.source, '') <> 'default' OR COALESCE(s.setting, '') <> '' OR COALESCE(s.reset_val, '') <> '' OR COALESCE(s.boot_val, '') <> '')) AND c.relowner <> r.oid AND c.relowner <> a.oid AND NOT pg_catalog.pg_has_role(r.oid, c.relowner, 'MEMBER') AND NOT pg_catalog.pg_has_role(a.oid, c.relowner, 'MEMBER') AND n.nspowner <> r.oid AND n.nspowner <> a.oid AND NOT pg_catalog.pg_has_role(r.oid, n.nspowner, 'MEMBER') AND NOT pg_catalog.pg_has_role(a.oid, n.nspowner, 'MEMBER') FROM pg_catalog.pg_roles r JOIN pg_catalog.pg_roles a ON a.rolname = 'munio_app' JOIN pg_catalog.pg_database d ON d.datname = pg_catalog.current_database() JOIN pg_catalog.pg_namespace n ON n.nspname = 'munio' JOIN pg_catalog.pg_class c ON c.relnamespace = n.oid AND c.relname = 'tenants' AND c.relkind = 'r' AND NOT c.relispartition WHERE r.rolname = 'munio_resolver'), false) AS role_posture_valid;"
            );
            assert_eq!(
                ddl.statements(),
                vec![
                    ddl.enable_rls(),
                    ddl.force_rls(),
                    ddl.revoke_all(),
                    ddl.grant_select(),
                    ddl.restrictive_select_policy(),
                    ddl.permissive_select_policy(),
                ]
            );
            assert_eq!(
                ddl.to_sql_script(),
                format!(
                    "{}\n{}\n{}\n{}\n{}\n{}\n",
                    ddl.enable_rls(),
                    ddl.force_rls(),
                    ddl.revoke_all(),
                    ddl.grant_select(),
                    ddl.restrictive_select_policy(),
                    ddl.permissive_select_policy()
                )
            );
        }

        // Cross-bundle policy name uniqueness validation across TenantRlsDdl and ResolverRlsDdl.
        let tenant_ddl = TenantRlsDdl::new(
            "munio",
            "tenants",
            "munio_app",
            "tenants_app_restrictive",
            "tenants_app_permissive",
        )?;
        let resolver_ddl = ResolverRlsDdl::new(
            "munio",
            "tenants",
            "munio_resolver",
            "munio_app",
            "tenants_resolver_restrictive",
            "tenants_resolver_permissive",
            ResolverLookupScope::TenantDiscovery,
        )?;
        let other_table_same_names = ResolverRlsDdl::new(
            "munio",
            "delegations",
            "munio_resolver",
            "munio_app",
            "tenants_app_restrictive",
            "tenants_app_permissive",
            ResolverLookupScope::DelegationByGrantorAndId,
        )?;
        validate_table_policy_uniqueness(
            &[&tenant_ddl],
            &[&resolver_ddl, &other_table_same_names],
        )?;
        let colliding_resolver = ResolverRlsDdl::new(
            "munio",
            "tenants",
            "munio_resolver",
            "munio_app",
            "tenants_app_restrictive",
            "tenants_resolver_other",
            ResolverLookupScope::TenantDiscovery,
        )?;
        assert_eq!(
            validate_table_policy_uniqueness(&[&tenant_ddl], &[&colliding_resolver]),
            Err(RlsDdlError::DuplicatePolicyName)
        );
        let colliding_tenant = TenantRlsDdl::new(
            "munio",
            "tenants",
            "munio_app_ro",
            "tenants_app_permissive",
            "tenants_ro_allow",
        )?;
        assert_eq!(
            validate_table_policy_uniqueness(&[&tenant_ddl, &colliding_tenant], &[]),
            Err(RlsDdlError::DuplicatePolicyName)
        );

        // Overlapping resolver and application role names are rejected.
        assert_eq!(
            ResolverRlsDdl::new(
                "munio",
                "tenants",
                "munio_app",
                "munio_app",
                "p_r",
                "p_p",
                ResolverLookupScope::TenantDiscovery
            ),
            Err(RlsDdlError::OverlappingRoles)
        );
        // Reserved, contextual, and predefined `pg_*` roles on either parameter are rejected.
        for bad_role in ["public", "pg_database_owner", "pg_read_all_data"] {
            assert_eq!(
                ResolverRlsDdl::new(
                    "munio",
                    "tenants",
                    bad_role,
                    "munio_app",
                    "p_r",
                    "p_p",
                    ResolverLookupScope::TenantDiscovery
                ),
                Err(RlsDdlError::ReservedRoleName)
            );
            assert_eq!(
                ResolverRlsDdl::new(
                    "munio",
                    "tenants",
                    "munio_resolver",
                    bad_role,
                    "p_r",
                    "p_p",
                    ResolverLookupScope::TenantDiscovery
                ),
                Err(RlsDdlError::ReservedRoleName)
            );
        }
        assert_eq!(
            ResolverRlsDdl::new(
                "munio",
                "tenants",
                "munio_resolver",
                "current_user",
                "p_r",
                "p_p",
                ResolverLookupScope::TenantDiscovery
            ),
            Err(RlsDdlError::ReservedRoleName)
        );
        // Invalid identifiers and duplicate policy names fail closed.
        assert_eq!(
            ResolverRlsDdl::new(
                "BadSchema",
                "tenants",
                "munio_resolver",
                "munio_app",
                "p_r",
                "p_p",
                ResolverLookupScope::TenantDiscovery
            ),
            Err(RlsDdlError::InvalidIdentifier { field: "schema" })
        );
        assert_eq!(
            ResolverRlsDdl::new(
                "munio",
                "BadTable",
                "munio_resolver",
                "munio_app",
                "p_r",
                "p_p",
                ResolverLookupScope::TenantDiscovery
            ),
            Err(RlsDdlError::InvalidIdentifier { field: "table" })
        );
        assert_eq!(
            ResolverRlsDdl::new(
                "munio",
                "tenants",
                "BadRole",
                "munio_app",
                "p_r",
                "p_p",
                ResolverLookupScope::TenantDiscovery
            ),
            Err(RlsDdlError::InvalidIdentifier {
                field: "resolver_role"
            })
        );
        assert_eq!(
            ResolverRlsDdl::new(
                "munio",
                "tenants",
                "munio_resolver",
                "BadApp",
                "p_r",
                "p_p",
                ResolverLookupScope::TenantDiscovery
            ),
            Err(RlsDdlError::InvalidIdentifier { field: "app_role" })
        );
        assert_eq!(
            ResolverRlsDdl::new(
                "munio",
                "tenants",
                "munio_resolver",
                "munio_app",
                "BadPol",
                "p_p",
                ResolverLookupScope::TenantDiscovery
            ),
            Err(RlsDdlError::InvalidIdentifier {
                field: "restrictive_policy_name"
            })
        );
        assert_eq!(
            ResolverRlsDdl::new(
                "munio",
                "tenants",
                "munio_resolver",
                "munio_app",
                "p_r",
                "BadPol",
                ResolverLookupScope::TenantDiscovery
            ),
            Err(RlsDdlError::InvalidIdentifier {
                field: "permissive_policy_name"
            })
        );
        assert_eq!(
            ResolverRlsDdl::new(
                "munio",
                "tenants",
                "munio_resolver",
                "munio_app",
                "same",
                "same",
                ResolverLookupScope::TenantDiscovery
            ),
            Err(RlsDdlError::DuplicatePolicyName)
        );
        Ok(())
    }

    #[test]
    fn complete_rls_posture_check_sql_verifies_flags_privileges_and_pg_policy_rows()
    -> Result<(), RlsDdlError> {
        let tenant_ddl = TenantRlsDdl::new(
            "munio",
            "org_units",
            "munio_app",
            "org_units_tenant_restrictive",
            "org_units_tenant_permissive",
        )?;
        let tenant_posture = tenant_ddl.rls_posture_check_sql();
        assert!(tenant_posture.starts_with("SELECT COALESCE(("));
        assert!(tenant_posture.ends_with("), false) AS rls_posture_valid;"));
        assert!(tenant_posture.contains(
            "NOT a.rolsuper AND NOT a.rolbypassrls AND NOT a.rolcreaterole AND NOT a.rolcreatedb AND NOT a.rolreplication"
        ));
        assert!(tenant_posture.contains(
            "WHERE (p.rolsuper OR p.rolbypassrls OR p.rolcreaterole OR p.rolcreatedb OR p.rolreplication)"
        ));
        assert!(tenant_posture.contains(
            "JOIN pg_catalog.pg_database d ON d.datname = pg_catalog.current_database()"
        ));
        assert!(tenant_posture.contains(
            "NOT EXISTS (SELECT 1 FROM pg_catalog.pg_db_role_setting drs WHERE drs.setdatabase IN (0::oid, d.oid) AND (drs.setrole = 0::oid OR EXISTS (SELECT 1 FROM pg_catalog.pg_roles sr WHERE sr.oid = drs.setrole AND (pg_catalog.pg_has_role(a.oid, sr.oid, 'MEMBER') OR pg_catalog.pg_has_role(sr.oid, a.oid, 'MEMBER')))) AND EXISTS (SELECT 1 FROM pg_catalog.unnest(drs.setconfig) AS cfg(entry) WHERE pg_catalog.btrim(pg_catalog.lower(pg_catalog.split_part(cfg.entry, '=', 1))) LIKE 'munio.%'))"
        ));
        let expected_current_gucs = pg_current_munio_guc_absence_sql();
        assert!(expected_current_gucs.starts_with("(COALESCE(pg_catalog.current_setting('"));
        assert!(expected_current_gucs.ends_with("', true), '') = '')"));
        for stmt in ContextGucStatement::ALL {
            assert!(expected_current_gucs.contains(&format!(
                "COALESCE(pg_catalog.current_setting('{}', true), '') = ''",
                stmt.guc_name()
            )));
        }
        for stmt in ResolverContextGucStatement::ALL {
            assert!(expected_current_gucs.contains(&format!(
                "COALESCE(pg_catalog.current_setting('{}', true), '') = ''",
                stmt.guc_name()
            )));
        }
        assert!(tenant_posture.contains(&format!(
            "AND {expected_current_gucs} AND {PG_SETTINGS_ABSENCE_SQL}"
        )));
        assert!(tenant_posture.contains("c.relowner <> a.oid"));
        assert!(tenant_posture.contains("NOT pg_catalog.pg_has_role(a.oid, c.relowner, 'MEMBER')"));
        assert!(tenant_posture.contains("n.nspowner <> a.oid"));
        assert!(tenant_posture.contains("NOT pg_catalog.pg_has_role(a.oid, n.nspowner, 'MEMBER')"));
        assert!(
            tenant_posture
                .contains("NOT pg_catalog.has_schema_privilege('public', n.oid, 'CREATE')")
        );
        assert!(
            tenant_posture.contains("NOT pg_catalog.has_schema_privilege(a.oid, n.oid, 'CREATE')")
        );
        assert!(tenant_posture.contains(
            "NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles p WHERE p.oid <> a.oid AND pg_catalog.pg_has_role(a.oid, p.oid, 'MEMBER') AND pg_catalog.has_schema_privilege(p.oid, n.oid, 'CREATE'))"
        ));
        assert!(tenant_posture.contains("c.relrowsecurity AND c.relforcerowsecurity"));
        assert!(tenant_posture.contains("c.relkind = 'r' AND NOT c.relispartition"));
        assert!(!tenant_posture.contains("relkind IN ('r', 'p')"));
        assert!(
            tenant_posture
                .contains("NOT pg_catalog.has_table_privilege('public', c.oid, 'SELECT')")
        );
        assert!(
            tenant_posture
                .contains("NOT pg_catalog.has_any_column_privilege('public', c.oid, 'SELECT')")
        );
        assert!(tenant_posture.contains(
            "NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles p WHERE p.oid <> a.oid AND pg_catalog.pg_has_role(a.oid, p.oid, 'MEMBER')"
        ));
        assert!(
            tenant_posture.contains("NOT pg_catalog.has_table_privilege(a.oid, c.oid, 'TRUNCATE')")
        );
        assert!(
            tenant_posture
                .contains("NOT pg_catalog.has_table_privilege(a.oid, c.oid, 'REFERENCES')")
        );
        assert!(
            tenant_posture.contains("NOT pg_catalog.has_table_privilege(a.oid, c.oid, 'TRIGGER')")
        );
        assert!(
            tenant_posture
                .contains("NOT pg_catalog.has_any_column_privilege(a.oid, c.oid, 'REFERENCES')")
        );
        assert!(tenant_posture.contains(
            "NOT EXISTS (SELECT 1 FROM pg_catalog.pg_policy xpol WHERE xpol.polrelid = c.oid AND xpol.polname NOT IN ('org_units_tenant_restrictive', 'org_units_tenant_permissive') AND (0::oid = ANY(xpol.polroles) OR EXISTS (SELECT 1 FROM unnest(xpol.polroles) AS pr(role_oid) WHERE pg_catalog.pg_has_role(a.oid, pr.role_oid, 'MEMBER'))))"
        ));
        assert!(tenant_posture.contains("pg_catalog.pg_policy pol"));
        assert!(tenant_posture.contains("pol.polname = 'org_units_tenant_restrictive'"));
        assert!(tenant_posture.contains("pol.polname = 'org_units_tenant_permissive'"));
        assert!(tenant_posture.contains("pol.polcmd = '*'"));
        assert!(tenant_posture.contains("pol.polroles = ARRAY[a.oid]::oid[]"));
        assert_eq!(
            tenant_ddl.expected_pg_normalized_predicate(),
            RLS_RESTRICTIVE_TENANT_PREDICATE_PG_NORMALIZED
        );
        assert_eq!(sql_escape_single_quotes("plain"), "plain");
        assert_eq!(sql_escape_single_quotes("a'b''c"), "a''b''''c");
        let escaped_tenant_expr =
            sql_escape_single_quotes(RLS_RESTRICTIVE_TENANT_PREDICATE_PG_NORMALIZED);
        assert!(escaped_tenant_expr.contains("current_setting(''munio.tenant_id''::text, true)"));
        assert!(tenant_posture.contains(&format!(
            "pol.polqual IS NOT NULL AND pg_catalog.pg_get_expr(pol.polqual, pol.polrelid) = '{escaped_tenant_expr}' AND pol.polwithcheck IS NOT NULL AND pg_catalog.pg_get_expr(pol.polwithcheck, pol.polrelid) = '{escaped_tenant_expr}'"
        )));

        for (scope, expected_norm) in [
            (
                ResolverLookupScope::TenantDiscovery,
                RLS_RESOLVER_TENANT_DISCOVERY_PREDICATE_PG_NORMALIZED,
            ),
            (
                ResolverLookupScope::PrincipalBinding,
                RLS_RESOLVER_PRINCIPAL_BINDING_PREDICATE_PG_NORMALIZED,
            ),
            (
                ResolverLookupScope::DelegationByGrantorAndId,
                RLS_RESOLVER_DELEGATION_PREDICATE_PG_NORMALIZED,
            ),
        ] {
            let resolver_ddl = ResolverRlsDdl::new(
                "munio",
                "tenants",
                "munio_resolver",
                "munio_app",
                "tenants_resolver_restrictive",
                "tenants_resolver_permissive",
                scope,
            )?;
            assert_eq!(
                resolver_ddl.expected_pg_normalized_predicate(),
                expected_norm
            );
            assert_eq!(scope.pg_normalized_predicate(), expected_norm);
            let role_only = resolver_ddl.role_disjointness_check_sql();
            assert!(!role_only.contains("relrowsecurity"));
            assert!(!role_only.contains("pg_policy"));
            assert!(role_only.contains("c.relkind = 'r' AND NOT c.relispartition"));
            assert!(role_only.contains("n.nspowner <> r.oid AND n.nspowner <> a.oid"));
            assert!(role_only.contains("NOT pg_catalog.pg_has_role(r.oid, n.nspowner, 'MEMBER')"));
            assert!(role_only.contains("NOT pg_catalog.pg_has_role(a.oid, n.nspowner, 'MEMBER')"));
            assert!(!role_only.contains("relkind IN ('r', 'p')"));
            assert!(role_only.ends_with("AS role_posture_valid;"));

            let full_posture = resolver_ddl.rls_posture_check_sql();
            assert!(full_posture.starts_with("SELECT COALESCE(("));
            assert!(full_posture.ends_with("), false) AS rls_posture_valid;"));
            assert!(full_posture.contains(
                "NOT r.rolsuper AND NOT r.rolbypassrls AND NOT r.rolcreaterole AND NOT r.rolcreatedb AND NOT r.rolreplication AND NOT a.rolsuper AND NOT a.rolbypassrls AND NOT a.rolcreaterole AND NOT a.rolcreatedb AND NOT a.rolreplication"
            ));
            assert!(full_posture.contains(
                "WHERE (p.rolsuper OR p.rolbypassrls OR p.rolcreaterole OR p.rolcreatedb OR p.rolreplication)"
            ));
            assert!(full_posture.contains(
                "JOIN pg_catalog.pg_database d ON d.datname = pg_catalog.current_database()"
            ));
            assert!(full_posture.contains(
                "NOT EXISTS (SELECT 1 FROM pg_catalog.pg_db_role_setting drs WHERE drs.setdatabase IN (0::oid, d.oid) AND (drs.setrole = 0::oid OR EXISTS (SELECT 1 FROM pg_catalog.pg_roles sr WHERE sr.oid = drs.setrole AND (pg_catalog.pg_has_role(r.oid, sr.oid, 'MEMBER') OR pg_catalog.pg_has_role(sr.oid, r.oid, 'MEMBER') OR pg_catalog.pg_has_role(a.oid, sr.oid, 'MEMBER') OR pg_catalog.pg_has_role(sr.oid, a.oid, 'MEMBER')))) AND EXISTS (SELECT 1 FROM pg_catalog.unnest(drs.setconfig) AS cfg(entry) WHERE pg_catalog.btrim(pg_catalog.lower(pg_catalog.split_part(cfg.entry, '=', 1))) LIKE 'munio.%'))"
            ));
            assert!(full_posture.contains(&format!(
                "AND {expected_current_gucs} AND {PG_SETTINGS_ABSENCE_SQL}"
            )));
            assert!(full_posture.contains("n.nspowner <> r.oid AND n.nspowner <> a.oid"));
            assert!(
                full_posture.contains("NOT pg_catalog.pg_has_role(r.oid, n.nspowner, 'MEMBER')")
            );
            assert!(
                full_posture.contains("NOT pg_catalog.pg_has_role(a.oid, n.nspowner, 'MEMBER')")
            );
            assert!(
                full_posture
                    .contains("NOT pg_catalog.has_schema_privilege('public', n.oid, 'CREATE')")
            );
            assert!(
                full_posture
                    .contains("NOT pg_catalog.has_schema_privilege(r.oid, n.oid, 'CREATE')")
            );
            assert!(
                full_posture
                    .contains("NOT pg_catalog.has_schema_privilege(a.oid, n.oid, 'CREATE')")
            );
            assert!(full_posture.contains(
                "NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles p WHERE (p.oid <> r.oid AND pg_catalog.pg_has_role(r.oid, p.oid, 'MEMBER') OR p.oid <> a.oid AND pg_catalog.pg_has_role(a.oid, p.oid, 'MEMBER')) AND pg_catalog.has_schema_privilege(p.oid, n.oid, 'CREATE'))"
            ));
            assert!(full_posture.contains("c.relrowsecurity AND c.relforcerowsecurity"));
            assert!(full_posture.contains("c.relkind = 'r' AND NOT c.relispartition"));
            assert!(!full_posture.contains("relkind IN ('r', 'p')"));
            assert!(
                full_posture
                    .contains("NOT pg_catalog.has_table_privilege('public', c.oid, 'SELECT')")
            );
            assert!(
                full_posture
                    .contains("NOT pg_catalog.has_any_column_privilege('public', c.oid, 'SELECT')")
            );
            assert!(full_posture.contains(
                "NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles p WHERE p.oid <> r.oid AND pg_catalog.pg_has_role(r.oid, p.oid, 'MEMBER')"
            ));
            assert!(full_posture.contains("has_table_privilege(r.oid, c.oid, 'SELECT')"));
            assert!(
                full_posture.contains("NOT pg_catalog.has_table_privilege(r.oid, c.oid, 'INSERT')")
            );
            assert!(
                full_posture.contains("NOT pg_catalog.has_table_privilege(r.oid, c.oid, 'UPDATE')")
            );
            assert!(
                full_posture.contains("NOT pg_catalog.has_table_privilege(r.oid, c.oid, 'DELETE')")
            );
            assert!(
                full_posture
                    .contains("NOT pg_catalog.has_table_privilege(r.oid, c.oid, 'TRUNCATE')")
            );
            assert!(
                full_posture
                    .contains("NOT pg_catalog.has_table_privilege(r.oid, c.oid, 'REFERENCES')")
            );
            assert!(
                full_posture
                    .contains("NOT pg_catalog.has_table_privilege(r.oid, c.oid, 'TRIGGER')")
            );
            assert!(
                full_posture
                    .contains("NOT pg_catalog.has_any_column_privilege(r.oid, c.oid, 'INSERT')")
            );
            assert!(
                full_posture
                    .contains("NOT pg_catalog.has_any_column_privilege(r.oid, c.oid, 'UPDATE')")
            );
            assert!(
                full_posture.contains(
                    "NOT pg_catalog.has_any_column_privilege(r.oid, c.oid, 'REFERENCES')"
                )
            );
            assert!(full_posture.contains(
                "NOT EXISTS (SELECT 1 FROM pg_catalog.pg_policy xpol WHERE xpol.polrelid = c.oid AND xpol.polname NOT IN ('tenants_resolver_restrictive', 'tenants_resolver_permissive') AND (0::oid = ANY(xpol.polroles) OR EXISTS (SELECT 1 FROM unnest(xpol.polroles) AS pr(role_oid) WHERE pg_catalog.pg_has_role(r.oid, pr.role_oid, 'MEMBER'))))"
            ));
            assert!(full_posture.contains("pol.polname = 'tenants_resolver_restrictive'"));
            assert!(full_posture.contains("pol.polname = 'tenants_resolver_permissive'"));
            assert!(full_posture.contains("pol.polcmd = 'r'"));
            assert!(full_posture.contains("pol.polroles = ARRAY[r.oid]::oid[]"));
            let escaped_resolver_expr = sql_escape_single_quotes(expected_norm);
            assert!(full_posture.contains(&format!(
                "pol.polqual IS NOT NULL AND pg_catalog.pg_get_expr(pol.polqual, pol.polrelid) = '{escaped_resolver_expr}' AND pol.polwithcheck IS NULL"
            )));
        }
        Ok(())
    }
}

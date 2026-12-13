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
//!   [`ResolverContextGucStatement`], and [`RlsDdlError`], constructing validated schema-qualified
//!   PostgreSQL DDL bundles for both post-resolution application access and least-privilege
//!   pre-resolution discovery under strictly disjoint `NOSUPERUSER NOBYPASSRLS` roles.

use alloc::borrow::ToOwned;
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
///    dedicated non-owner database role created with `NOSUPERUSER NOBYPASSRLS`.
/// 4. **Restrictive tenant policy:** Attach an `AS RESTRICTIVE FOR ALL` policy to the application
///    role with both `USING` and explicit `WITH CHECK` set to this predicate so reads (`SELECT`),
///    inserts (`INSERT`), updates (`UPDATE`), and deletes (`DELETE`) all fail closed to the bound
///    tenant and no additional permissive policy can widen cross-tenant visibility.
/// 5. **Permissive access policy:** Because PostgreSQL denies all access when only restrictive
///    policies exist, attach the applicable `AS PERMISSIVE` policy (or policies) granting intended
///    access to the application role.
pub const RLS_RESTRICTIVE_TENANT_PREDICATE: &str =
    "tenant_id = NULLIF(current_setting('munio.tenant_id', true), '')::uuid";

/// Normative PostgreSQL restrictive RLS predicate for pre-resolution tenant lookup by ID.
pub const RLS_RESOLVER_TENANT_BY_ID_PREDICATE: &str =
    "tenant_id = NULLIF(current_setting('munio.resolver_tenant_id', true), '')::uuid";

/// Normative PostgreSQL restrictive RLS predicate for pre-resolution tenant lookup by canonical
/// slug.
pub const RLS_RESOLVER_TENANT_BY_SLUG_PREDICATE: &str =
    "slug = NULLIF(current_setting('munio.resolver_tenant_slug', true), '')";

/// Normative PostgreSQL restrictive RLS predicate for pre-resolution principal-binding lookup.
pub const RLS_RESOLVER_PRINCIPAL_BINDING_PREDICATE: &str = "tenant_id = NULLIF(current_setting('munio.resolver_tenant_id', true), '')::uuid AND principal_id = NULLIF(current_setting('munio.resolver_principal_id', true), '') AND issuer = NULLIF(current_setting('munio.resolver_principal_issuer', true), '') AND subject = NULLIF(current_setting('munio.resolver_principal_subject', true), '')";

/// Normative PostgreSQL restrictive RLS predicate for pre-resolution delegation lookup scoped by
/// grantor tenant and delegation identifier.
pub const RLS_RESOLVER_DELEGATION_PREDICATE: &str = "grantor_tenant_id = NULLIF(current_setting('munio.resolver_tenant_id', true), '')::uuid AND delegation_id = NULLIF(current_setting('munio.resolver_delegation_id', true), '')";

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
    /// The restrictive and permissive policy names on the same table must be distinct.
    DuplicatePolicyName,
    /// Reserved or contextual PostgreSQL role specifications (`public`, `current_user`,
    /// `current_role`, `session_user`, `none`) cannot be used as an RLS database role.
    ReservedRoleName,
    /// The pre-resolution resolver role and post-resolution application role must be strictly
    /// distinct roles with disjoint role membership.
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
                "restrictive and permissive RLS policy names on the same table must be distinct",
            ),
            Self::ReservedRoleName => f.write_str(
                "reserved or contextual PostgreSQL role specification cannot be used as an RLS database role",
            ),
            Self::OverlappingRoles => f.write_str(
                "resolver and application RLS database roles must be distinct and have disjoint role membership",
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

/// Return `true` iff `raw` is a PostgreSQL reserved or contextual role specification
/// (`public`, `current_user`, `current_role`, `session_user`, or `none`) that must never be
/// accepted as a literal application role in generated RLS policy DDL.
#[must_use]
pub fn is_reserved_pg_role_name(raw: &str) -> bool {
    matches!(
        raw,
        "public" | "current_user" | "current_role" | "session_user" | "none"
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
/// Provision `<app_role>` as a dedicated **non-owner** role with `NOSUPERUSER NOBYPASSRLS`.
/// `FORCE ROW LEVEL SECURITY` protects against accidental table-owner execution, but PostgreSQL
/// superusers and roles with `BYPASSRLS` still bypass row-level security. Keep `<app_role>`
/// strictly disjoint from any pre-resolution resolver role provisioned via [`ResolverRlsDdl`]
/// (neither role may be granted membership in the other) so application-role restrictive policies
/// never apply to pre-resolution lookups and resolver read policies never widen application access.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TenantRlsDdl {
    schema: String,
    table: String,
    app_role: String,
    enable_rls: String,
    force_rls: String,
    restrictive_policy: String,
    permissive_policy: String,
}

impl TenantRlsDdl {
    /// Construct a validated schema-qualified PostgreSQL RLS DDL bundle for `"<schema>"."<table>"`
    /// accessed by the non-owner `NOSUPERUSER NOBYPASSRLS` application role `app_role`.
    ///
    /// Both the restrictive and permissive `FOR ALL` policies include explicit `USING` and
    /// `WITH CHECK` clauses bound to [`RLS_RESTRICTIVE_TENANT_PREDICATE`].
    ///
    /// # Errors
    ///
    /// Returns [`RlsDdlError::InvalidIdentifier`] if any identifier fails
    /// [`is_canonical_pg_identifier`], [`RlsDdlError::ReservedRoleName`] if `app_role` is a
    /// reserved or contextual PostgreSQL role specification (`public`, `current_user`,
    /// `current_role`, `session_user`, or `none`), or [`RlsDdlError::DuplicatePolicyName`] if
    /// `restrictive_policy_name == permissive_policy_name`.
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

    /// Return the validated non-owner `NOSUPERUSER NOBYPASSRLS` application role name.
    #[must_use]
    pub fn app_role(&self) -> &str {
        &self.app_role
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
}

/// Fixed transaction-local PostgreSQL lookup GUC statements used exclusively by the
/// least-privilege pre-resolution resolver role before full [`ContextGucStatement`] bindings are
/// established.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum ResolverContextGucStatement {
    /// Bind `munio.resolver_tenant_id` to the validated target or grantor tenant UUID.
    TenantId,
    /// Bind `munio.resolver_tenant_slug` to the validated canonical tenant slug.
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
    /// Tenant lookup by exact canonical tenant UUID (`munio.resolver_tenant_id`).
    TenantById,
    /// Tenant lookup by exact canonical slug (`munio.resolver_tenant_slug`).
    TenantBySlug,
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
            Self::TenantById => RLS_RESOLVER_TENANT_BY_ID_PREDICATE,
            Self::TenantBySlug => RLS_RESOLVER_TENANT_BY_SLUG_PREDICATE,
            Self::PrincipalBinding => RLS_RESOLVER_PRINCIPAL_BINDING_PREDICATE,
            Self::DelegationByGrantorAndId => RLS_RESOLVER_DELEGATION_PREDICATE,
        }
    }

    /// Return the exact set of transaction-local [`ResolverContextGucStatement`] bindings required
    /// before executing a query under this discovery scope.
    #[must_use]
    pub const fn required_gucs(self) -> &'static [ResolverContextGucStatement] {
        match self {
            Self::TenantById => &[ResolverContextGucStatement::TenantId],
            Self::TenantBySlug => &[ResolverContextGucStatement::TenantSlug],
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

/// Validated, normative PostgreSQL read-only RLS DDL bundle for a dedicated pre-resolution
/// discovery resolver role on a schema-qualified table.
///
/// # Security & Role-Disjointness Contract
///
/// 1. Provision `<resolver_role>` as a dedicated **non-owner** database role with
///    `NOSUPERUSER NOBYPASSRLS`.
/// 2. Keep `<resolver_role>` and `<app_role>` strictly disjoint: `<resolver_role>` MUST NOT equal
///    `<app_role>`, MUST NOT be a member of `<app_role>`, and `<app_role>` MUST NOT be a member of
///    `<resolver_role>`. Disjoint role membership guarantees that application-role `AS RESTRICTIVE`
///    policies never silently deny resolver discovery AND resolver `FOR SELECT` policies never
///    widen post-resolution application reads.
/// 3. Grants are strictly read-only (`REVOKE ALL` followed by `GRANT SELECT`), and generated RLS
///    policies apply exclusively to `FOR SELECT` bound to verified transaction-local lookup GUCs
///    ([`ResolverContextGucStatement`]), so unrelated rows and all writes (`INSERT`, `UPDATE`,
///    `DELETE`) fail closed by PostgreSQL default-deny semantics.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolverRlsDdl {
    schema: String,
    table: String,
    resolver_role: String,
    app_role: String,
    lookup_scope: ResolverLookupScope,
    revoke_all: String,
    grant_select: String,
    restrictive_select_policy: String,
    permissive_select_policy: String,
}

impl ResolverRlsDdl {
    /// Construct a validated schema-qualified read-only resolver RLS DDL bundle for
    /// `"<schema>"."<table>"` targeting `resolver_role`, verifying strict role separation from
    /// `app_role`.
    ///
    /// # Errors
    ///
    /// Returns [`RlsDdlError::InvalidIdentifier`] if any identifier fails
    /// [`is_canonical_pg_identifier`], [`RlsDdlError::ReservedRoleName`] if `resolver_role` or
    /// `app_role` is a reserved/contextual PostgreSQL role specification,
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
            lookup_scope,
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

    /// Return the disjoint application role name checked during DDL construction.
    #[must_use]
    pub fn app_role(&self) -> &str {
        &self.app_role
    }

    /// Return the pre-resolution lookup scope enforced by this policy bundle.
    #[must_use]
    pub const fn lookup_scope(&self) -> ResolverLookupScope {
        self.lookup_scope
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

    /// Return all ordered DDL statements required to provision read-only resolver access.
    #[must_use]
    pub fn statements(&self) -> Vec<&str> {
        vec![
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
            "{}\n{}\n{}\n{}\n",
            self.revoke_all,
            self.grant_select,
            self.restrictive_select_policy,
            self.permissive_select_policy
        )
    }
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
/// non-owner `NOSUPERUSER NOBYPASSRLS` runtime role, an `AS RESTRICTIVE FOR ALL` policy with both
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
    /// Bind `munio.policy_revision` to the verified policy revision digest.
    PolicyRevision,
    /// Bind `munio.request_id` to the server-generated canonical request identifier.
    RequestId,
    /// Bind `munio.recovery_generation` to the trusted canonical decimal recovery generation.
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

    #[kani::proof]
    #[kani::unwind(64)]
    #[kani::solver(cadical)]
    fn kani_rls_statement_fixed() {
        let idx: usize = kani::any();
        kani::assume(idx < ContextGucStatement::ALL.len());
        let stmt = ContextGucStatement::ALL[idx];
        let sql = stmt.sql();
        let guc = stmt.guc_name();

        let expected = match stmt {
            ContextGucStatement::TenantId => (
                "munio.tenant_id",
                "SELECT set_config('munio.tenant_id', $1, true)",
            ),
            ContextGucStatement::PrincipalId => (
                "munio.principal_id",
                "SELECT set_config('munio.principal_id', $1, true)",
            ),
            ContextGucStatement::PrincipalIssuer => (
                "munio.principal_issuer",
                "SELECT set_config('munio.principal_issuer', $1, true)",
            ),
            ContextGucStatement::PrincipalSubject => (
                "munio.principal_subject",
                "SELECT set_config('munio.principal_subject', $1, true)",
            ),
            ContextGucStatement::DelegationId => (
                "munio.delegation_id",
                "SELECT set_config('munio.delegation_id', $1, true)",
            ),
            ContextGucStatement::PolicyRevision => (
                "munio.policy_revision",
                "SELECT set_config('munio.policy_revision', $1, true)",
            ),
            ContextGucStatement::RequestId => (
                "munio.request_id",
                "SELECT set_config('munio.request_id', $1, true)",
            ),
            ContextGucStatement::RecoveryGeneration => (
                "munio.recovery_generation",
                "SELECT set_config('munio.recovery_generation', $1, true)",
            ),
        };
        assert_eq!(guc, expected.0);
        assert_eq!(sql, expected.1);

        // Pairwise distinctness across all eight fixed statements.
        let other_idx: usize = kani::any();
        kani::assume(other_idx < ContextGucStatement::ALL.len());
        let other = ContextGucStatement::ALL[other_idx];
        assert_eq!(stmt == other, stmt.sql() == other.sql());
        assert_eq!(stmt == other, stmt.guc_name() == other.guc_name());

        kani::cover!(stmt == ContextGucStatement::TenantId);
        kani::cover!(stmt == ContextGucStatement::RecoveryGeneration);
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
    #[kani::unwind(66)]
    #[kani::solver(cadical)]
    fn kani_pg_identifier_and_resolver_guc_boundaries() {
        let raw: [u8; 64] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= raw.len());
        let slice = &raw[..len];
        let valid = is_canonical_pg_identifier_bytes(slice);
        if len == 0 || len > MAX_PG_IDENTIFIER_LEN {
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

        let idx: usize = kani::any();
        kani::assume(idx < ResolverContextGucStatement::ALL.len());
        let stmt = ResolverContextGucStatement::ALL[idx];
        let other_idx: usize = kani::any();
        kani::assume(other_idx < ResolverContextGucStatement::ALL.len());
        let other = ResolverContextGucStatement::ALL[other_idx];
        assert_eq!(stmt == other, stmt.sql() == other.sql());
        assert_eq!(stmt == other, stmt.guc_name() == other.guc_name());
        kani::cover!(stmt == ResolverContextGucStatement::TenantId);
        kani::cover!(stmt == ResolverContextGucStatement::DelegationId);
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

        // Reserved and contextual PostgreSQL role specifications are explicitly rejected.
        for reserved_role in [
            "public",
            "current_user",
            "current_role",
            "session_user",
            "none",
        ] {
            assert!(is_reserved_pg_role_name(reserved_role));
            assert_eq!(
                TenantRlsDdl::new("munio", "org_units", reserved_role, "p_r", "p_p"),
                Err(RlsDdlError::ReservedRoleName)
            );
        }
        assert!(!is_reserved_pg_role_name("munio_app"));
        assert!(format!("{}", RlsDdlError::ReservedRoleName).contains("role"));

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
        assert!(format!("{}", RlsDdlError::OverlappingRoles).contains("disjoint"));
        Ok(())
    }

    #[test]
    fn resolver_rls_ddl_and_gucs_enforce_read_only_scoped_disjoint_role_contract()
    -> Result<(), RlsDdlError> {
        let expected_gucs = [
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
                ResolverLookupScope::TenantById,
                RLS_RESOLVER_TENANT_BY_ID_PREDICATE,
                1usize,
            ),
            (
                ResolverLookupScope::TenantBySlug,
                RLS_RESOLVER_TENANT_BY_SLUG_PREDICATE,
                1usize,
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
            assert_eq!(ddl.lookup_scope(), scope);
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
            assert_eq!(ddl.statements().len(), 4);
            assert_eq!(
                ddl.to_sql_script(),
                format!(
                    "{}\n{}\n{}\n{}\n",
                    ddl.revoke_all(),
                    ddl.grant_select(),
                    ddl.restrictive_select_policy(),
                    ddl.permissive_select_policy()
                )
            );
        }

        // Overlapping resolver and application roles are rejected.
        assert_eq!(
            ResolverRlsDdl::new(
                "munio",
                "tenants",
                "munio_app",
                "munio_app",
                "p_r",
                "p_p",
                ResolverLookupScope::TenantById
            ),
            Err(RlsDdlError::OverlappingRoles)
        );
        // Reserved roles on either role parameter are rejected.
        assert_eq!(
            ResolverRlsDdl::new(
                "munio",
                "tenants",
                "public",
                "munio_app",
                "p_r",
                "p_p",
                ResolverLookupScope::TenantById
            ),
            Err(RlsDdlError::ReservedRoleName)
        );
        assert_eq!(
            ResolverRlsDdl::new(
                "munio",
                "tenants",
                "munio_resolver",
                "current_user",
                "p_r",
                "p_p",
                ResolverLookupScope::TenantById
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
                ResolverLookupScope::TenantById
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
                ResolverLookupScope::TenantById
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
                ResolverLookupScope::TenantById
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
                ResolverLookupScope::TenantById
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
                ResolverLookupScope::TenantById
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
                ResolverLookupScope::TenantById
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
                ResolverLookupScope::TenantById
            ),
            Err(RlsDdlError::DuplicatePolicyName)
        );
        Ok(())
    }
}

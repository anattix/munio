//! Canonical PostgreSQL schema generation (`munio` schema, core tables, per-role RLS bundles,
//! `munio_guc_guard` function) and static schema-admission validation.
//!
//! Because Munio is in pre-`v0.1.0` development, this module emits one clean canonical schema
//! definition with zero stacked legacy migration chains. Every DDL script and every protected
//! query template must pass [`validate_schema_admission`] before deployment.

use std::collections::{BTreeMap, BTreeSet};

use munio_contracts::tenancy::{
    ContextGucStatement, RLS_RESTRICTIVE_TENANT_PREDICATE, ResolverLookupScope, ResolverRlsDdl,
    TenantRlsDdl, validate_table_policy_uniqueness,
};

use crate::error::PgStoreError;
use crate::roles::{
    CoreTable, RoleOperation, RuntimeRole, VerifiedRoleConnection, admitted_operations,
};
use crate::wire::PgConnection;

/// Canonical PostgreSQL schema name owning all Munio tables and guard functions.
pub const MUNIO_SCHEMA: &str = "munio";

/// Canonical materialized CTE prefix that MUST open every protected query template.
pub const GUARD_CTE_PREFIX: &str =
    "WITH g AS MATERIALIZED (SELECT munio.munio_guc_guard($1, $2, $3, $4) AS ok)";

/// Violation reported by [`validate_schema_admission`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SchemaAdmissionViolation {
    /// Protected table is missing `ALTER TABLE ... ENABLE ROW LEVEL SECURITY`.
    MissingEnableRls(String),
    /// Protected table is missing `ALTER TABLE ... FORCE ROW LEVEL SECURITY`.
    MissingForceRls(String),
    /// Protected table is missing an `AS RESTRICTIVE` policy for a required tenant runtime role.
    MissingRestrictivePolicy {
        /// Table name.
        table: String,
        /// Missing runtime role.
        role: String,
    },
    /// Protected table is missing an `AS PERMISSIVE` policy for a required tenant runtime role.
    MissingPermissivePolicy {
        /// Table name.
        table: String,
        /// Missing runtime role.
        role: String,
    },
    /// An RLS policy targets `PUBLIC`.
    PolicyTargetsPublic {
        /// Table name.
        table: String,
        /// Offending policy name.
        policy: String,
    },
    /// An RLS policy uses a permissive fallback predicate (`COALESCE` or `IS NULL OR`).
    PermissiveFallbackPredicate {
        /// Table name.
        table: String,
        /// Offending policy name.
        policy: String,
    },
    /// A mutating or `FOR ALL` RLS policy omits an explicit `WITH CHECK` clause.
    MissingWithCheck {
        /// Table name.
        table: String,
        /// Offending policy name.
        policy: String,
    },
    /// A tenant runtime RLS policy predicate drifted from [`RLS_RESTRICTIVE_TENANT_PREDICATE`].
    PredicateDrift {
        /// Table name.
        table: String,
        /// Offending policy name.
        policy: String,
    },
    /// A view definition omitted `security_invoker = true` (owner-privileged view bypasses RLS).
    OwnerPrivilegedViewWithoutSecurityInvoker(String),
    /// A `SECURITY DEFINER` function is not in the explicit admitted allowlist.
    UnadmittedSecurityDefiner(String),
    /// An admitted `SECURITY DEFINER` function body calls `set_config` or dynamic `EXECUTE`.
    AdmittedFunctionMutatesGucOrExecutesDynamicSql(String),
    /// A protected query template does not open with [`GUARD_CTE_PREFIX`].
    UnguardedProtectedQueryTemplate(usize),
    /// A protected query template opens with [`GUARD_CTE_PREFIX`] but does not gate
    /// unconditionally on CTE `g` (`FROM g WHERE g.ok` as sole source for `INSERT`, or scalar
    /// `InitPlan` `(SELECT g.ok FROM g)` for `SELECT`/`UPDATE`/`DELETE`), allowing PostgreSQL to
    /// skip guard evaluation on 0-row or RLS-filtered scans.
    UnreferencedGuardCte(usize),
    /// A table definition used a legacy `SERIAL`/`BIGSERIAL`/`SMALLSERIAL` pseudo-type instead of
    /// `GENERATED ALWAYS AS IDENTITY`.
    ForbiddenSerialColumn {
        /// Table name.
        table: String,
    },
    /// A later DDL statement disabled or unforced RLS on a protected table.
    RlsDisabledOrUnforcedAfterEnable(String),
    /// A later DDL statement dropped or altered a protected RLS policy.
    DroppedOrAlteredProtectedPolicy {
        /// Table name.
        table: String,
        /// Policy name.
        policy: String,
    },
    /// A later `ALTER VIEW` statement disabled or reset `security_invoker` on a view.
    ViewSecurityInvokerWeakened(String),
}

/// Complete canonical PostgreSQL DDL bundle for `munio-store-pg`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanonicalPgSchema {
    tenant_ddls: Vec<TenantRlsDdl>,
    resolver_ddl: ResolverRlsDdl,
    full_ddl: String,
}

impl CanonicalPgSchema {
    /// Construct and cross-validate the canonical pre-`v0.1.0` PostgreSQL schema, per-role RLS
    /// bundles for all 7 tenant runtime roles across all 6 core tables, the `munio_resolver`
    /// tenant-discovery RLS bundle, least-privilege role grants, and `munio.munio_guc_guard`.
    ///
    /// # Errors
    ///
    /// Returns [`PgStoreError::RlsDdl`] if any generated RLS bundle or uniqueness check fails.
    pub fn build() -> Result<Self, PgStoreError> {
        let mut tenant_ddls = Vec::new();
        for &table in CoreTable::ALL {
            for &role in RuntimeRole::TENANT_RUNTIME_ROLES {
                let restrictive_name = format!("rls_r_{}_{}", table.as_str(), role.as_str());
                let permissive_name = format!("rls_p_{}_{}", table.as_str(), role.as_str());
                let ddl = TenantRlsDdl::new(
                    MUNIO_SCHEMA,
                    table.as_str(),
                    role.as_str(),
                    &restrictive_name,
                    &permissive_name,
                )?;
                tenant_ddls.push(ddl);
            }
        }

        let resolver_ddl = ResolverRlsDdl::new(
            MUNIO_SCHEMA,
            CoreTable::Tenants.as_str(),
            RuntimeRole::Resolver.as_str(),
            RuntimeRole::App.as_str(),
            "rls_r_tenants_munio_resolver",
            "rls_p_tenants_munio_resolver",
            ResolverLookupScope::TenantDiscovery,
        )?;

        let tenant_refs: Vec<&TenantRlsDdl> = tenant_ddls.iter().collect();
        validate_table_policy_uniqueness(&tenant_refs, &[&resolver_ddl])?;

        let mut script = String::new();
        script.push_str(&render_schema_and_tables_sql());
        script.push('\n');
        script.push_str(&render_guc_guard_function_sql());
        script.push('\n');
        script.push_str(&render_role_grants_sql());
        script.push('\n');
        for ddl in &tenant_ddls {
            script.push_str(&ddl.to_sql_script());
        }
        script.push_str(&resolver_ddl.to_sql_script());

        Ok(Self {
            tenant_ddls,
            resolver_ddl,
            full_ddl: script,
        })
    }

    /// Return all generated [`TenantRlsDdl`] bundles (`6 tables x 7 tenant runtime roles = 42`).
    #[must_use]
    pub fn tenant_ddls(&self) -> &[TenantRlsDdl] {
        &self.tenant_ddls
    }

    /// Return the generated [`ResolverRlsDdl`] bundle for `munio.tenants`.
    #[must_use]
    pub const fn resolver_ddl(&self) -> &ResolverRlsDdl {
        &self.resolver_ddl
    }

    /// Return the full canonical PostgreSQL DDL script.
    #[must_use]
    pub fn full_ddl(&self) -> &str {
        &self.full_ddl
    }
}

fn render_schema_and_tables_sql() -> String {
    let mut out = String::new();
    out.push_str("CREATE SCHEMA IF NOT EXISTS \"munio\";\n");
    out.push_str("REVOKE ALL ON SCHEMA \"munio\" FROM PUBLIC;\n");
    for &role in RuntimeRole::ALL {
        out.push_str(&format!(
            "GRANT USAGE ON SCHEMA \"munio\" TO \"{}\";\n",
            role.as_str()
        ));
    }
    out.push_str(
        "CREATE TABLE \"munio\".\"tenants\" (\n\
         \x20\x20tenant_id UUID PRIMARY KEY,\n\
         \x20\x20slug TEXT NOT NULL UNIQUE,\n\
         \x20\x20lifecycle_state TEXT NOT NULL,\n\
         \x20\x20msp_parent_id UUID NULL,\n\
         \x20\x20revision BIGINT NOT NULL CHECK (revision >= 1)\n\
         );\n",
    );
    out.push_str(
        "CREATE TABLE \"munio\".\"trust_floor_versions\" (\n\
         \x20\x20tenant_id UUID NOT NULL REFERENCES \"munio\".\"tenants\" (tenant_id),\n\
         \x20\x20epoch BIGINT NOT NULL CHECK (epoch >= 1),\n\
         \x20\x20state_digest TEXT NOT NULL,\n\
         \x20\x20PRIMARY KEY (tenant_id, epoch)\n\
         );\n",
    );
    out.push_str(
        "CREATE TABLE \"munio\".\"trust_floor_restore_fences\" (\n\
         \x20\x20tenant_id UUID PRIMARY KEY REFERENCES \"munio\".\"tenants\" (tenant_id),\n\
         \x20\x20fenced BOOLEAN NOT NULL,\n\
         \x20\x20required_epoch BIGINT NOT NULL CHECK (required_epoch >= 0),\n\
         \x20\x20reason TEXT NOT NULL,\n\
         \x20\x20updated_at_epoch BIGINT NOT NULL CHECK (updated_at_epoch >= 0)\n\
         );\n",
    );
    out.push_str(
        "CREATE TABLE \"munio\".\"outbox_events\" (\n\
         \x20\x20tenant_id UUID NOT NULL REFERENCES \"munio\".\"tenants\" (tenant_id),\n\
         \x20\x20event_id TEXT NOT NULL,\n\
         \x20\x20event_kind TEXT NOT NULL,\n\
         \x20\x20payload_digest TEXT NOT NULL,\n\
         \x20\x20status TEXT NOT NULL,\n\
         \x20\x20expires_at_unix_secs BIGINT NOT NULL,\n\
         \x20\x20claimed_by TEXT NULL,\n\
         \x20\x20lease_expires_at_unix_secs BIGINT NULL,\n\
         \x20\x20PRIMARY KEY (tenant_id, event_id)\n\
         );\n",
    );
    out.push_str(
        "CREATE TABLE \"munio\".\"idempotency_outcomes\" (\n\
         \x20\x20tenant_id UUID NOT NULL REFERENCES \"munio\".\"tenants\" (tenant_id),\n\
         \x20\x20idempotency_key TEXT NOT NULL,\n\
         \x20\x20request_digest TEXT NOT NULL,\n\
         \x20\x20response_digest TEXT NOT NULL,\n\
         \x20\x20expires_at_unix_secs BIGINT NOT NULL,\n\
         \x20\x20PRIMARY KEY (tenant_id, idempotency_key)\n\
         );\n",
    );
    out.push_str(
        "CREATE TABLE \"munio\".\"durable_receipts\" (\n\
         \x20\x20tenant_id UUID NOT NULL REFERENCES \"munio\".\"tenants\" (tenant_id),\n\
         \x20\x20receipt_id TEXT NOT NULL,\n\
         \x20\x20floor_epoch BIGINT NOT NULL CHECK (floor_epoch >= 0),\n\
         \x20\x20payload_digest TEXT NOT NULL,\n\
         \x20\x20seq BIGINT GENERATED ALWAYS AS IDENTITY NOT NULL,\n\
         \x20\x20PRIMARY KEY (tenant_id, receipt_id)\n\
         );\n",
    );
    out
}

/// Render the `SECURITY INVOKER` `munio.munio_guc_guard` function verifying all 8 canonical
/// `ContextGucStatement::ALL` GUCs against `expected_digest` using domain-separated length-framed
/// canonical encoding (`munio-guc-guard-v1:<len>:<val>;...`), emitting a structured `RAISE LOG`
/// line for journal reconciliation, and raising SQLSTATE `MU001` on mismatch.
#[must_use]
pub fn render_guc_guard_function_sql() -> String {
    let mut guc_exprs = Vec::with_capacity(ContextGucStatement::ALL.len());
    for stmt in ContextGucStatement::ALL {
        let guc = stmt.guc_name();
        guc_exprs.push(format!(
            "pg_catalog.octet_length(COALESCE(pg_catalog.current_setting('{guc}', true), ''))::text \
             || ':' || COALESCE(pg_catalog.current_setting('{guc}', true), '') || ';'"
        ));
    }
    let framed_body = guc_exprs.join(" || ");
    let mut sql = format!(
        "CREATE OR REPLACE FUNCTION \"munio\".\"munio_guc_guard\"(\n\
         \x20\x20expected_digest TEXT,\n\
         \x20\x20guard_salt TEXT,\n\
         \x20\x20stmt_seq BIGINT,\n\
         \x20\x20arg_digest TEXT\n\
         ) RETURNS BOOLEAN\n\
         LANGUAGE plpgsql\n\
         SECURITY INVOKER\n\
         SET search_path = pg_catalog\n\
         AS $$\n\
         DECLARE\n\
         \x20\x20actual_digest TEXT;\n\
         BEGIN\n\
         \x20\x20actual_digest := pg_catalog.encode(\n\
         \x20\x20\x20\x20pg_catalog.sha256(\n\
         \x20\x20\x20\x20\x20\x20pg_catalog.convert_to(\n\
         \x20\x20\x20\x20\x20\x20\x20\x20'munio-guc-guard-v1:' || pg_catalog.octet_length(guard_salt)::text || ':' || guard_salt || ';' || {framed_body},\n\
         \x20\x20\x20\x20\x20\x20\x20\x20'UTF8'\n\
         \x20\x20\x20\x20\x20\x20)\n\
         \x20\x20\x20\x20),\n\
         \x20\x20\x20\x20'hex'\n\
         \x20\x20);\n\
         \x20\x20RAISE LOG 'munio_guc_guard pid=% xid=% seq=% ctx=% arg=%',\n\
         \x20\x20\x20\x20pg_catalog.pg_backend_pid(),\n\
         \x20\x20\x20\x20pg_catalog.txid_current(),\n\
         \x20\x20\x20\x20stmt_seq,\n\
         \x20\x20\x20\x20actual_digest,\n\
         \x20\x20\x20\x20arg_digest;\n\
         \x20\x20IF actual_digest IS DISTINCT FROM expected_digest THEN\n\
         \x20\x20\x20\x20RAISE EXCEPTION 'munio_guc_guard context digest mismatch'\n\
         \x20\x20\x20\x20\x20\x20USING ERRCODE = 'MU001';\n\
         \x20\x20END IF;\n\
         \x20\x20RETURN TRUE;\n\
         END;\n\
         $$;\n\
         REVOKE ALL ON FUNCTION \"munio\".\"munio_guc_guard\"(TEXT, TEXT, BIGINT, TEXT) FROM PUBLIC;\n"
    );
    for &role in RuntimeRole::TENANT_RUNTIME_ROLES {
        sql.push_str(&format!(
            "GRANT EXECUTE ON FUNCTION \"munio\".\"munio_guc_guard\"(TEXT, TEXT, BIGINT, TEXT) TO \"{}\";\n",
            role.as_str()
        ));
    }
    sql
}

fn render_role_grants_sql() -> String {
    let mut out = String::new();
    for &table in CoreTable::ALL {
        out.push_str(&format!(
            "REVOKE ALL ON TABLE \"munio\".\"{}\" FROM PUBLIC;\n",
            table.as_str()
        ));
        for &role in RuntimeRole::TENANT_RUNTIME_ROLES {
            out.push_str(&format!(
                "REVOKE ALL ON TABLE \"munio\".\"{}\" FROM \"{}\";\n",
                table.as_str(),
                role.as_str()
            ));
            let ops = admitted_operations(role, table);
            if !ops.is_empty() {
                let op_list: Vec<&str> = ops.into_iter().map(RoleOperation::as_sql).collect();
                out.push_str(&format!(
                    "GRANT {} ON TABLE \"munio\".\"{}\" TO \"{}\";\n",
                    op_list.join(", "),
                    table.as_str(),
                    role.as_str()
                ));
            }
        }
    }
    out
}

/// Split a SQL script into individual statements while stripping `--` line comments and `/* ... */`
/// block comments outside string literals (`'...'`) and dollar-quoted blocks (`$$...$$`).
fn split_sql_statements(script: &str) -> Vec<String> {
    let mut statements = Vec::new();
    let mut current = String::new();
    let mut rest = script;

    while !rest.is_empty() {
        if let Some(after) = rest.strip_prefix("--") {
            rest = match after.split_once('\n') {
                Some((_, tail)) => tail,
                None => "",
            };
            current.push(' ');
        } else if let Some(after) = rest.strip_prefix("/*") {
            rest = match after.split_once("*/") {
                Some((_, tail)) => tail,
                None => "",
            };
            current.push(' ');
        } else if let Some(mut after) = rest.strip_prefix('\'') {
            current.push('\'');
            loop {
                if let Some((chunk, tail)) = after.split_once('\'') {
                    current.push_str(chunk);
                    current.push('\'');
                    if let Some(escaped_tail) = tail.strip_prefix('\'') {
                        current.push('\'');
                        after = escaped_tail;
                    } else {
                        rest = tail;
                        break;
                    }
                } else {
                    current.push_str(after);
                    rest = "";
                    break;
                }
            }
        } else if let Some(after) = rest.strip_prefix("$$") {
            current.push_str("$$");
            if let Some((body, tail)) = after.split_once("$$") {
                current.push_str(body);
                current.push_str("$$");
                rest = tail;
            } else {
                current.push_str(after);
                rest = "";
            }
        } else if let Some(after) = rest.strip_prefix(';') {
            let trimmed = current.trim();
            if !trimmed.is_empty() {
                statements.push(trimmed.to_owned());
            }
            current.clear();
            rest = after;
        } else if let Some(ch) = rest.chars().next() {
            current.push(ch);
            rest = &rest[ch.len_utf8()..];
        }
    }

    let trailing = current.trim();
    if !trailing.is_empty() {
        statements.push(trailing.to_owned());
    }
    statements
}

fn normalize_ws_lower(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut prev_ws = true;
    for ch in input.chars() {
        if ch.is_ascii_whitespace() {
            if !prev_ws {
                out.push(' ');
                prev_ws = true;
            }
        } else {
            out.push(ch.to_ascii_lowercase());
            prev_ws = false;
        }
    }
    if out.ends_with(' ') {
        out.pop();
    }
    out
}

fn strip_ident_quotes(raw: &str) -> &str {
    raw.trim()
        .trim_matches('"')
        .rsplit('.')
        .next()
        .unwrap_or("")
        .trim_matches('"')
}

/// Extract `(optional_schema, object_name)` in lowercase from a SQL identifier token such as
/// `"munio"."tenants"` or `tenants`.
fn split_schema_qualified_ident(raw: &str) -> (Option<String>, String) {
    let trimmed = raw.trim();
    if let Some((schema_part, obj_part)) = trimmed.rsplit_once('.') {
        (
            Some(schema_part.trim().trim_matches('"').to_ascii_lowercase()),
            obj_part.trim().trim_matches('"').to_ascii_lowercase(),
        )
    } else {
        (None, trimmed.trim_matches('"').to_ascii_lowercase())
    }
}

fn targets_munio_schema(schema: Option<&str>) -> bool {
    matches!(schema, None | Some(MUNIO_SCHEMA))
}

fn contains_serial_pseudo_type(stmt: &str) -> bool {
    let lower = stmt.to_ascii_lowercase();
    let mut tok = String::new();
    let mut in_quote = false;
    for ch in lower.chars() {
        if ch == '\'' {
            in_quote = !in_quote;
            tok.clear();
            continue;
        }
        if in_quote {
            continue;
        }
        if ch.is_ascii_alphanumeric() || ch == '_' {
            tok.push(ch);
        } else {
            if matches!(tok.as_str(), "serial" | "bigserial" | "smallserial") {
                return true;
            }
            tok.clear();
        }
    }
    matches!(tok.as_str(), "serial" | "bigserial" | "smallserial")
}

/// Verify that the SQL body after [`GUARD_CTE_PREFIX`] forces unconditional evaluation of CTE `g`
/// even when the target table returns 0 rows or RLS filters out all rows:
/// - `INSERT` templates MUST select exclusively `FROM g WHERE g.ok`.
/// - `SELECT`/`UPDATE`/`DELETE` (and multi-CTE) templates MUST gate via an uncorrelated scalar
///   `InitPlan` predicate `(SELECT g.ok FROM g)`, rejecting table-joined `FROM tbl, g` / `USING g`
///   forms that PostgreSQL can skip as the inner side of a Nested Loop when the outer scan yields
///   0 rows.
fn template_consumes_guard_cte(norm_tpl: &str, expected_prefix: &str) -> bool {
    let Some(body) = norm_tpl.strip_prefix(expected_prefix) else {
        return false;
    };
    let trimmed = body.trim_start();
    if trimmed.starts_with("insert ") {
        return trimmed.contains(" from g where g.ok");
    }
    trimmed.contains("(select g.ok from g)")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OrderedRlsOp {
    EnableRls,
    DisableRls,
    ForceRls,
    NoForceRls,
    CreateRestrictive,
    CreatePermissive,
    DropRestrictive,
    DropPermissive,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct OrderedRlsState {
    enabled: bool,
    forced: bool,
    restrictive: bool,
    permissive: bool,
    saw_downgrade: bool,
}

#[must_use]
const fn apply_ordered_rls_op(mut state: OrderedRlsState, op: OrderedRlsOp) -> OrderedRlsState {
    match op {
        OrderedRlsOp::EnableRls => state.enabled = true,
        OrderedRlsOp::DisableRls => {
            state.enabled = false;
            state.saw_downgrade = true;
        }
        OrderedRlsOp::ForceRls => state.forced = true,
        OrderedRlsOp::NoForceRls => {
            state.forced = false;
            state.saw_downgrade = true;
        }
        OrderedRlsOp::CreateRestrictive => state.restrictive = true,
        OrderedRlsOp::CreatePermissive => state.permissive = true,
        OrderedRlsOp::DropRestrictive => {
            state.restrictive = false;
            state.saw_downgrade = true;
        }
        OrderedRlsOp::DropPermissive => {
            state.permissive = false;
            state.saw_downgrade = true;
        }
    }
    state
}

#[must_use]
const fn ordered_rls_state_admitted(state: OrderedRlsState) -> bool {
    state.enabled && state.forced && state.restrictive && state.permissive && !state.saw_downgrade
}

#[must_use]
const fn record_policy_drop(
    state: OrderedRlsState,
    was_restrictive: bool,
    was_permissive: bool,
) -> OrderedRlsState {
    if was_permissive && !was_restrictive {
        apply_ordered_rls_op(state, OrderedRlsOp::DropPermissive)
    } else {
        apply_ordered_rls_op(state, OrderedRlsOp::DropRestrictive)
    }
}

fn extract_balanced_paren_after(haystack: &str, keyword: &str) -> Option<String> {
    let lower = haystack.to_ascii_lowercase();
    let pos = lower.find(keyword)?;
    let after = &haystack[pos + keyword.len()..];
    let open_rel = after.find('(')?;
    let slice = &after[open_rel + 1..];
    let mut depth = 1usize;
    let mut in_quote = false;
    for (i, ch) in slice.char_indices() {
        if ch == '\'' {
            in_quote = !in_quote;
            continue;
        }
        if in_quote {
            continue;
        }
        if ch == '(' {
            depth += 1;
        } else if ch == ')' {
            depth -= 1;
            if depth == 0 {
                return Some(slice[..i].trim().to_owned());
            }
        }
    }
    None
}

fn normalize_predicate_compact(pred: &str) -> String {
    normalize_ws_lower(pred)
        .replace("( ", "(")
        .replace(" )", ")")
        .replace(" ,", ",")
        .replace(" =", "=")
        .replace("= ", "=")
}

fn has_fallback_predicate(pred: &str) -> bool {
    let lower = normalize_ws_lower(pred);
    lower.contains("coalesce(")
        || lower.contains("coalesce (")
        || lower.contains("is null or")
        || lower.contains("or current_setting")
}

fn extract_dollar_quoted_body(stmt: &str) -> Option<&str> {
    let first = stmt.find("$$")?;
    let rest = &stmt[first + 2..];
    let second = rest.find("$$")?;
    Some(&rest[..second])
}

#[derive(Debug, Clone, Copy)]
struct TableRlsPosture {
    enable_rls: bool,
    force_rls: bool,
    has_restrictive: bool,
    has_permissive: bool,
    targets_public: bool,
    has_with_check: bool,
    has_fallback_predicate: bool,
    predicate_matches: bool,
}

/// Pure core admission predicate verified by Kani for table-level RLS readiness.
#[must_use]
const fn table_rls_posture_core(p: TableRlsPosture) -> bool {
    p.enable_rls
        && p.force_rls
        && p.has_restrictive
        && p.has_permissive
        && !p.targets_public
        && p.has_with_check
        && !p.has_fallback_predicate
        && p.predicate_matches
}

/// Statically validate a PostgreSQL DDL script and every protected query template against Munio's
/// fail-closed schema admission rules:
/// - Every table in `protected_tables` has both `ENABLE ROW LEVEL SECURITY` and `FORCE ROW LEVEL
///   SECURITY`.
/// - Every table in `protected_tables` has both an `AS RESTRICTIVE` and an `AS PERMISSIVE` policy
///   for every role in `required_tenant_roles`.
/// - Zero policies target `PUBLIC`, zero policies use `COALESCE` / `IS NULL OR` fallbacks, every
///   `FOR ALL`/`FOR INSERT`/`FOR UPDATE` policy includes an explicit `WITH CHECK`, and every
///   tenant-role policy predicate matches [`RLS_RESTRICTIVE_TENANT_PREDICATE`].
/// - Every view specifies `security_invoker = true` (or `on`).
/// - Every `SECURITY DEFINER` function is listed in `admitted_security_definer_fns` and its body
///   contains neither `set_config` nor dynamic `EXECUTE`.
/// - Every query template in `query_templates` opens with [`GUARD_CTE_PREFIX`].
///
/// # Errors
///
/// Returns [`PgStoreError::SchemaAdmissionFailed`] listing every detected violation.
pub fn validate_schema_admission(
    sql_script: &str,
    protected_tables: &[&str],
    required_tenant_roles: &[RuntimeRole],
    admitted_security_definer_fns: &[&str],
    query_templates: &[&str],
) -> Result<(), PgStoreError> {
    let mut violations = Vec::new();
    let statements = split_sql_statements(sql_script);

    let protected_set: BTreeSet<String> = protected_tables
        .iter()
        .map(|t| t.to_ascii_lowercase())
        .collect();
    let admitted_sd_set: BTreeSet<String> = admitted_security_definer_fns
        .iter()
        .map(|f| strip_ident_quotes(f).to_ascii_lowercase())
        .collect();
    let tenant_role_names: BTreeSet<&str> =
        required_tenant_roles.iter().map(|r| r.as_str()).collect();

    let mut rls_states: BTreeMap<String, OrderedRlsState> = BTreeMap::new();
    let mut restrictive_policies: BTreeMap<(String, String), BTreeSet<String>> = BTreeMap::new();
    let mut permissive_policies: BTreeMap<(String, String), BTreeSet<String>> = BTreeMap::new();
    let mut public_tables: BTreeSet<String> = BTreeSet::new();
    let mut missing_with_check_tables: BTreeSet<String> = BTreeSet::new();
    let mut fallback_tables: BTreeSet<String> = BTreeSet::new();
    let mut drifted_tables: BTreeSet<String> = BTreeSet::new();

    let expected_pred = normalize_predicate_compact(RLS_RESTRICTIVE_TENANT_PREDICATE);

    for stmt in &statements {
        let norm = normalize_ws_lower(stmt);
        let words: Vec<&str> = norm.split_whitespace().collect();
        if words.is_empty() {
            continue;
        }

        // CREATE TABLE ... — reject legacy SERIAL/BIGSERIAL/SMALLSERIAL pseudo-types.
        if words.len() >= 3 && words[0] == "create" && words[1] == "table" {
            let tbl_idx = if words.get(2..5) == Some(&["if", "not", "exists"][..]) {
                5
            } else {
                2
            };
            if let Some(&tbl_tok) = words.get(tbl_idx) {
                let raw_name = tbl_tok.split('(').next().unwrap_or(tbl_tok);
                let (schema_opt, table) = split_schema_qualified_ident(raw_name);
                if targets_munio_schema(schema_opt.as_deref()) && contains_serial_pseudo_type(stmt)
                {
                    violations.push(SchemaAdmissionViolation::ForbiddenSerialColumn { table });
                }
            }
            continue;
        }

        // ALTER TABLE [ONLY] <name> ENABLE/DISABLE/FORCE/NO FORCE ROW LEVEL SECURITY
        if let ["alter", "table", rest @ ..] = words.as_slice() {
            let rest = match rest {
                ["only", tail @ ..] => tail,
                _ => rest,
            };
            if let [tbl_tok, action @ ..] = rest {
                let (schema_opt, table) = split_schema_qualified_ident(tbl_tok);
                if targets_munio_schema(schema_opt.as_deref()) {
                    if action == ["enable", "row", "level", "security"] {
                        let entry = rls_states.entry(table).or_default();
                        *entry = apply_ordered_rls_op(*entry, OrderedRlsOp::EnableRls);
                    } else if action == ["force", "row", "level", "security"] {
                        let entry = rls_states.entry(table).or_default();
                        *entry = apply_ordered_rls_op(*entry, OrderedRlsOp::ForceRls);
                    } else if action == ["disable", "row", "level", "security"] {
                        let entry = rls_states.entry(table).or_default();
                        *entry = apply_ordered_rls_op(*entry, OrderedRlsOp::DisableRls);
                    } else if action == ["no", "force", "row", "level", "security"] {
                        let entry = rls_states.entry(table).or_default();
                        *entry = apply_ordered_rls_op(*entry, OrderedRlsOp::NoForceRls);
                    }
                }
            }
            continue;
        }

        // DROP POLICY [IF EXISTS] <name> ON <table>
        if words.len() >= 5 && words[0] == "drop" && words[1] == "policy" {
            let name_idx = if words.get(2..4) == Some(&["if", "exists"][..]) {
                4
            } else {
                2
            };
            if let Some(&pol_tok) = words.get(name_idx)
                && let Some(on_pos) = words.iter().position(|&w| w == "on")
                && let Some(&tbl_tok) = words.get(on_pos + 1)
            {
                let (schema_opt, table) = split_schema_qualified_ident(tbl_tok);
                let policy = strip_ident_quotes(pol_tok).to_owned();
                if targets_munio_schema(schema_opt.as_deref()) && protected_set.contains(&table) {
                    let was_r = restrictive_policies
                        .remove(&(table.clone(), policy.clone()))
                        .is_some();
                    let was_p = permissive_policies
                        .remove(&(table.clone(), policy.clone()))
                        .is_some();
                    let entry = rls_states.entry(table.clone()).or_default();
                    *entry = record_policy_drop(*entry, was_r, was_p);
                    violations.push(SchemaAdmissionViolation::DroppedOrAlteredProtectedPolicy {
                        table,
                        policy,
                    });
                }
            }
            continue;
        }

        // ALTER POLICY <name> ON <table> ...
        if words.len() >= 5 && words[0] == "alter" && words[1] == "policy" {
            let policy = strip_ident_quotes(words[2]).to_owned();
            if let Some(on_pos) = words.iter().position(|&w| w == "on")
                && let Some(&tbl_tok) = words.get(on_pos + 1)
            {
                let (schema_opt, table) = split_schema_qualified_ident(tbl_tok);
                if targets_munio_schema(schema_opt.as_deref()) && protected_set.contains(&table) {
                    let was_r = restrictive_policies
                        .remove(&(table.clone(), policy.clone()))
                        .is_some();
                    let was_p = permissive_policies
                        .remove(&(table.clone(), policy.clone()))
                        .is_some();
                    let entry = rls_states.entry(table.clone()).or_default();
                    *entry = record_policy_drop(*entry, was_r, was_p);
                    violations.push(SchemaAdmissionViolation::DroppedOrAlteredProtectedPolicy {
                        table,
                        policy,
                    });
                }
            }
            continue;
        }

        // CREATE POLICY <name> ON <table> ...
        if words.len() >= 5 && words[0] == "create" && words[1] == "policy" {
            let policy = strip_ident_quotes(words[2]).to_owned();
            let Some(on_pos) = words.iter().position(|&w| w == "on") else {
                continue;
            };
            let Some(&tbl_tok) = words.get(on_pos + 1) else {
                continue;
            };
            let (schema_opt, table) = split_schema_qualified_ident(tbl_tok);
            if !targets_munio_schema(schema_opt.as_deref()) || !protected_set.contains(&table) {
                continue;
            }

            let is_restrictive = norm.contains(" as restrictive ");
            let is_select_only = norm.contains(" for select ");

            // Extract target role(s) after ` to ` up to ` using` or ` with ` or end.
            let target_role_raw = norm.find(" to ").map(|p| &norm[p + 4..]).map(|rest| {
                let end = rest
                    .find(" using")
                    .or_else(|| rest.find(" with "))
                    .unwrap_or(rest.len());
                rest[..end].trim()
            });
            let mut policy_roles = Vec::new();
            if let Some(raw_roles) = target_role_raw {
                for r in raw_roles.split(',') {
                    let role = strip_ident_quotes(r).to_owned();
                    if !role.is_empty() {
                        policy_roles.push(role);
                    }
                }
            } else {
                // Omitting `TO` defaults to `PUBLIC` in PostgreSQL.
                policy_roles.push("public".to_owned());
            }

            let mut targets_public = false;
            let mut applies_to_tenant_role = false;
            for role in &policy_roles {
                if role == "public" {
                    targets_public = true;
                } else if tenant_role_names.contains(role.as_str()) {
                    applies_to_tenant_role = true;
                    if is_restrictive {
                        restrictive_policies
                            .entry((table.clone(), policy.clone()))
                            .or_default()
                            .insert(role.clone());
                        let entry = rls_states.entry(table.clone()).or_default();
                        *entry = apply_ordered_rls_op(*entry, OrderedRlsOp::CreateRestrictive);
                    } else {
                        permissive_policies
                            .entry((table.clone(), policy.clone()))
                            .or_default()
                            .insert(role.clone());
                        let entry = rls_states.entry(table.clone()).or_default();
                        *entry = apply_ordered_rls_op(*entry, OrderedRlsOp::CreatePermissive);
                    }
                }
            }
            if targets_public {
                public_tables.insert(table.clone());
                violations.push(SchemaAdmissionViolation::PolicyTargetsPublic {
                    table: table.clone(),
                    policy: policy.clone(),
                });
            }

            let using_expr = extract_balanced_paren_after(stmt, "using");
            let with_check_expr = extract_balanced_paren_after(stmt, "with check");

            let mut fallback = false;
            if let Some(ref u) = using_expr
                && has_fallback_predicate(u)
            {
                fallback = true;
            }
            if let Some(ref wc) = with_check_expr
                && has_fallback_predicate(wc)
            {
                fallback = true;
            }
            if fallback {
                fallback_tables.insert(table.clone());
                violations.push(SchemaAdmissionViolation::PermissiveFallbackPredicate {
                    table: table.clone(),
                    policy: policy.clone(),
                });
            }

            if !is_select_only && with_check_expr.is_none() {
                missing_with_check_tables.insert(table.clone());
                violations.push(SchemaAdmissionViolation::MissingWithCheck {
                    table: table.clone(),
                    policy: policy.clone(),
                });
            }

            if applies_to_tenant_role {
                let using_ok = using_expr
                    .as_deref()
                    .is_some_and(|u| normalize_predicate_compact(u) == expected_pred);
                let check_ok = if is_select_only {
                    true
                } else {
                    with_check_expr
                        .as_deref()
                        .is_some_and(|wc| normalize_predicate_compact(wc) == expected_pred)
                };
                if !using_ok || !check_ok {
                    drifted_tables.insert(table.clone());
                    violations.push(SchemaAdmissionViolation::PredicateDrift {
                        table: table.clone(),
                        policy: policy.clone(),
                    });
                }
            }
            continue;
        }

        // ALTER VIEW <name> SET (security_invoker = false/off/0) or RESET (security_invoker)
        if words.len() >= 4 && words[0] == "alter" && words[1] == "view" {
            let view_name = strip_ident_quotes(words[2]).to_owned();
            let compact = norm.replace(' ', "");
            if compact.contains("reset(security_invoker)")
                || compact.contains("security_invoker=false")
                || compact.contains("security_invoker=off")
                || compact.contains("security_invoker=0")
            {
                violations.push(SchemaAdmissionViolation::ViewSecurityInvokerWeakened(
                    view_name,
                ));
            }
            continue;
        }

        // CREATE [OR REPLACE] VIEW <name> [WITH (security_invoker = true)] AS ...
        if words[0] == "create"
            && let Some(view_pos) = words.iter().position(|&w| w == "view")
            && view_pos <= 4
        {
            let view_name = words
                .get(view_pos + 1)
                .map(|w| strip_ident_quotes(w).to_owned())
                .unwrap_or_else(|| "<unnamed>".to_owned());
            let compact = norm.replace(' ', "");
            let has_invoker = compact.contains("security_invoker=true")
                || compact.contains("security_invoker=on")
                || compact.contains("security_invoker=1");
            if !has_invoker {
                violations.push(
                    SchemaAdmissionViolation::OwnerPrivilegedViewWithoutSecurityInvoker(view_name),
                );
            }
            continue;
        }

        // ALTER FUNCTION <name>(...) ... SECURITY DEFINER
        if words.len() >= 3
            && words[0] == "alter"
            && words[1] == "function"
            && norm.contains("security definer")
        {
            let fn_before_paren = words[2].split('(').next().unwrap_or("");
            let fn_name = strip_ident_quotes(fn_before_paren).to_owned();
            if !admitted_sd_set.contains(&fn_name) {
                violations.push(SchemaAdmissionViolation::UnadmittedSecurityDefiner(fn_name));
            }
            continue;
        }

        // CREATE [OR REPLACE] FUNCTION <name>(...) ... SECURITY DEFINER ...
        if words[0] == "create"
            && let Some(fn_pos) = words.iter().position(|&w| w == "function")
            && fn_pos <= 3
            && norm.contains("security definer")
        {
            let raw_fn = words.get(fn_pos + 1).copied().unwrap_or("");
            let fn_before_paren = raw_fn.split('(').next().unwrap_or("");
            let fn_name = strip_ident_quotes(fn_before_paren).to_owned();
            if !admitted_sd_set.contains(&fn_name) {
                violations.push(SchemaAdmissionViolation::UnadmittedSecurityDefiner(fn_name));
            } else if let Some(body) = extract_dollar_quoted_body(stmt) {
                let body_lower = normalize_ws_lower(body);
                let mutates_guc = body_lower.contains("set_config")
                    || body_lower.contains("set local ")
                    || body_lower.contains("set session ");
                let dynamic_exec = body_lower
                    .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                    .any(|tok| tok == "execute");
                if mutates_guc || dynamic_exec {
                    violations.push(
                        SchemaAdmissionViolation::AdmittedFunctionMutatesGucOrExecutesDynamicSql(
                            fn_name,
                        ),
                    );
                }
            }
        }
    }

    let mut restrictive_roles: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for ((table, _), roles) in &restrictive_policies {
        restrictive_roles
            .entry(table.clone())
            .or_default()
            .extend(roles.iter().cloned());
    }
    let mut permissive_roles: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for ((table, _), roles) in &permissive_policies {
        permissive_roles
            .entry(table.clone())
            .or_default()
            .extend(roles.iter().cloned());
    }

    let mut any_posture_failed = false;
    for &table in protected_tables {
        let lower_table = table.to_ascii_lowercase();
        let rls_state = rls_states.get(&lower_table).copied().unwrap_or_default();
        let has_enable = rls_state.enabled;
        let has_force = rls_state.forced;
        if !has_enable {
            violations.push(SchemaAdmissionViolation::MissingEnableRls(
                lower_table.clone(),
            ));
        }
        if !has_force {
            violations.push(SchemaAdmissionViolation::MissingForceRls(
                lower_table.clone(),
            ));
        }
        let had_policy_drop = violations.iter().any(|v| {
            matches!(
                v,
                SchemaAdmissionViolation::DroppedOrAlteredProtectedPolicy { table: t, .. }
                    if t == &lower_table
            )
        });
        if !ordered_rls_state_admitted(rls_state) && rls_state.saw_downgrade && !had_policy_drop {
            violations.push(SchemaAdmissionViolation::RlsDisabledOrUnforcedAfterEnable(
                lower_table.clone(),
            ));
        }
        let r_set = restrictive_roles.get(&lower_table);
        let p_set = permissive_roles.get(&lower_table);
        let targets_public = public_tables.contains(&lower_table);
        let has_with_check = !missing_with_check_tables.contains(&lower_table);
        let has_fallback = fallback_tables.contains(&lower_table);
        let pred_matches = !drifted_tables.contains(&lower_table);
        for &role in required_tenant_roles {
            let role_name = role.as_str();
            let has_r = r_set.is_some_and(|s| s.contains(role_name));
            let has_p = p_set.is_some_and(|s| s.contains(role_name));
            if !table_rls_posture_core(TableRlsPosture {
                enable_rls: has_enable,
                force_rls: has_force,
                has_restrictive: has_r,
                has_permissive: has_p,
                targets_public,
                has_with_check,
                has_fallback_predicate: has_fallback,
                predicate_matches: pred_matches,
            }) {
                any_posture_failed = true;
                if !has_r {
                    violations.push(SchemaAdmissionViolation::MissingRestrictivePolicy {
                        table: lower_table.clone(),
                        role: role_name.to_owned(),
                    });
                }
                if !has_p {
                    violations.push(SchemaAdmissionViolation::MissingPermissivePolicy {
                        table: lower_table.clone(),
                        role: role_name.to_owned(),
                    });
                }
            }
        }
    }

    let expected_prefix = normalize_ws_lower(GUARD_CTE_PREFIX);
    for (idx, template) in query_templates.iter().enumerate() {
        let norm_tpl = normalize_ws_lower(template);
        if !norm_tpl.starts_with(&expected_prefix) {
            violations.push(SchemaAdmissionViolation::UnguardedProtectedQueryTemplate(
                idx,
            ));
        } else if !template_consumes_guard_cte(&norm_tpl, &expected_prefix) {
            violations.push(SchemaAdmissionViolation::UnreferencedGuardCte(idx));
        }
    }

    if violations.is_empty() && !any_posture_failed {
        Ok(())
    } else {
        Err(PgStoreError::SchemaAdmissionFailed(violations))
    }
}

fn pg_decompiled_predicate_is_canonical(expr: &str) -> bool {
    let lower = normalize_ws_lower(expr);
    if has_fallback_predicate(&lower) {
        return false;
    }
    let Some((lhs, rhs)) = lower.split_once('=') else {
        return false;
    };
    let lhs_has_tenant_col = lhs
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .any(|tok| tok == "tenant_id");
    lhs_has_tenant_col
        && rhs.contains("current_setting('munio.tenant_id'")
        && rhs.contains("nullif(")
}

/// Verify the live installed PostgreSQL catalog (`pg_class`, `pg_policy`, `pg_proc`) in schema
/// `munio` on a verified connection:
/// - Every table in `protected_tables` has both `relrowsecurity = true` and
///   `relforcerowsecurity = true`.
/// - Zero policies target `PUBLIC`, zero policies contain fallback predicates, every non-SELECT
///   policy carries a non-empty `WITH CHECK` expression, and every `(table, role)` pair in
///   `protected_tables x required_tenant_roles` has both a restrictive and a permissive policy
///   with canonical `munio.tenant_id` predicates.
/// - Every view in `munio` enables `security_invoker = true` (or `on`).
/// - Every `SECURITY DEFINER` function in `munio` appears in `admitted_security_definer_fns`.
///
/// # Errors
///
/// Returns [`PgStoreError::CatalogVerificationFailed`] listing every catalog violation, or a
/// transport/server error if catalog inspection fails.
pub fn verify_installed_catalog_rls_posture<C: PgConnection>(
    conn: &mut VerifiedRoleConnection<C>,
    protected_tables: &[&str],
    required_tenant_roles: &[RuntimeRole],
    admitted_security_definer_fns: &[&str],
) -> Result<(), PgStoreError> {
    let mut issues = Vec::new();
    let raw = conn.conn_mut();

    // 1. Check table RLS enable + force posture.
    let rel_res = raw.query_simple(
        "SELECT c.relname::text, c.relrowsecurity, c.relforcerowsecurity \
         FROM pg_catalog.pg_class c \
         JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace \
         WHERE n.nspname = 'munio' AND c.relkind IN ('r', 'p')",
    )?;
    let mut table_flags: BTreeMap<String, (bool, bool)> = BTreeMap::new();
    for row in &rel_res.rows {
        let name = row.get_str(0)?.to_ascii_lowercase();
        let enabled = matches!(row.get_str(1)?, "t" | "true");
        let forced = matches!(row.get_str(2)?, "t" | "true");
        table_flags.insert(name, (enabled, forced));
    }
    for &table in protected_tables {
        let key = table.to_ascii_lowercase();
        match table_flags.get(&key) {
            None => issues.push(format!(
                "protected table `munio.{key}` missing from catalog"
            )),
            Some((enabled, forced)) => {
                if !*enabled {
                    issues.push(format!("table `munio.{key}` has relrowsecurity=false"));
                }
                if !*forced {
                    issues.push(format!("table `munio.{key}` has relforcerowsecurity=false"));
                }
            }
        }
    }

    // 2. Check pg_policy rows for every protected table.
    let pol_res = raw.query_simple(
        "SELECT c.relname::text, p.polname::text, p.polpermissive, p.polcmd::text, \
                COALESCE(r.rolname::text, 'public'), \
                COALESCE(pg_catalog.pg_get_expr(p.polqual, p.polrelid), ''), \
                COALESCE(pg_catalog.pg_get_expr(p.polwithcheck, p.polrelid), '') \
         FROM pg_catalog.pg_policy p \
         JOIN pg_catalog.pg_class c ON c.oid = p.polrelid \
         JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace \
         CROSS JOIN LATERAL unnest(p.polroles) AS u(role_oid) \
         LEFT JOIN pg_catalog.pg_roles r ON r.oid = u.role_oid \
         WHERE n.nspname = 'munio'",
    )?;
    let protected_set: BTreeSet<String> = protected_tables
        .iter()
        .map(|t| t.to_ascii_lowercase())
        .collect();
    let tenant_role_names: BTreeSet<&str> =
        required_tenant_roles.iter().map(|r| r.as_str()).collect();
    let mut restrictive_seen: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut permissive_seen: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();

    for row in &pol_res.rows {
        let table = row.get_str(0)?.to_ascii_lowercase();
        if !protected_set.contains(&table) {
            continue;
        }
        let policy = row.get_str(1)?;
        let is_permissive = matches!(row.get_str(2)?, "t" | "true");
        let cmd = row.get_str(3)?;
        let role = row.get_str(4)?.to_ascii_lowercase();
        let qual = row.get_str(5)?;
        let with_check = row.get_str(6)?;

        if role == "public" {
            issues.push(format!(
                "policy `{policy}` on `munio.{table}` targets PUBLIC"
            ));
        }
        if has_fallback_predicate(qual) || has_fallback_predicate(with_check) {
            issues.push(format!(
                "policy `{policy}` on `munio.{table}` uses fallback predicate"
            ));
        }
        if cmd != "r" && with_check.trim().is_empty() {
            issues.push(format!(
                "policy `{policy}` on `munio.{table}` omits WITH CHECK"
            ));
        }
        if tenant_role_names.contains(role.as_str()) {
            let qual_ok = pg_decompiled_predicate_is_canonical(qual);
            let check_ok = cmd == "r" || pg_decompiled_predicate_is_canonical(with_check);
            if !qual_ok || !check_ok {
                issues.push(format!(
                    "policy `{policy}` on `munio.{table}` drifted from canonical tenant predicate"
                ));
            } else if is_permissive {
                permissive_seen.entry(table).or_default().insert(role);
            } else {
                restrictive_seen.entry(table).or_default().insert(role);
            }
        }
    }

    for &table in protected_tables {
        let key = table.to_ascii_lowercase();
        for &role in required_tenant_roles {
            let rname = role.as_str();
            if !restrictive_seen
                .get(&key)
                .is_some_and(|set| set.contains(rname))
            {
                issues.push(format!(
                    "table `munio.{key}` missing restrictive policy for `{rname}`"
                ));
            }
            if !permissive_seen
                .get(&key)
                .is_some_and(|set| set.contains(rname))
            {
                issues.push(format!(
                    "table `munio.{key}` missing permissive policy for `{rname}`"
                ));
            }
        }
    }

    // 3. Check views in schema munio for security_invoker=true.
    let view_res = raw.query_simple(
        "SELECT c.relname::text, COALESCE(array_to_string(c.reloptions, ','), '') \
         FROM pg_catalog.pg_class c \
         JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace \
         WHERE n.nspname = 'munio' AND c.relkind = 'v'",
    )?;
    for row in &view_res.rows {
        let view_name = row.get_str(0)?;
        let opts = row.get_str(1)?.to_ascii_lowercase().replace(' ', "");
        if !(opts.contains("security_invoker=true")
            || opts.contains("security_invoker=on")
            || opts.contains("security_invoker=1"))
        {
            issues.push(format!(
                "view `munio.{view_name}` lacks security_invoker=true"
            ));
        }
    }

    // 4. Check SECURITY DEFINER functions in schema munio.
    let admitted_sd: BTreeSet<String> = admitted_security_definer_fns
        .iter()
        .map(|f| strip_ident_quotes(f).to_ascii_lowercase())
        .collect();
    let fn_res = raw.query_simple(
        "SELECT p.proname::text \
         FROM pg_catalog.pg_proc p \
         JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace \
         WHERE n.nspname = 'munio' AND p.prosecdef",
    )?;
    for row in &fn_res.rows {
        let fn_name = row.get_str(0)?.to_ascii_lowercase();
        if !admitted_sd.contains(&fn_name) {
            issues.push(format!(
                "unadmitted SECURITY DEFINER function `munio.{fn_name}`"
            ));
        }
    }

    if issues.is_empty() {
        Ok(())
    } else {
        Err(PgStoreError::CatalogVerificationFailed(issues))
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    #[kani::solver(cadical)]
    fn kani_schema_admission_requires_all_rls_invariants() {
        let enable_rls: bool = kani::any();
        let force_rls: bool = kani::any();
        let has_restrictive: bool = kani::any();
        let has_permissive: bool = kani::any();
        let targets_public: bool = kani::any();
        let has_with_check: bool = kani::any();
        let has_fallback: bool = kani::any();
        let pred_ok: bool = kani::any();

        let admitted = table_rls_posture_core(TableRlsPosture {
            enable_rls,
            force_rls,
            has_restrictive,
            has_permissive,
            targets_public,
            has_with_check,
            has_fallback_predicate: has_fallback,
            predicate_matches: pred_ok,
        });
        if admitted {
            assert!(enable_rls);
            assert!(force_rls);
            assert!(has_restrictive);
            assert!(has_permissive);
            assert!(!targets_public);
            assert!(has_with_check);
            assert!(!has_fallback);
            assert!(pred_ok);
        }
        kani::cover!(admitted);
        kani::cover!(!admitted && !force_rls);
        kani::cover!(!admitted && targets_public);
        kani::cover!(!admitted && has_fallback);
    }

    #[kani::proof]
    #[kani::solver(cadical)]
    fn kani_ordered_rls_transition_rejects_disable_or_drop_after_enable() {
        let op_choice: u8 = kani::any();
        kani::assume(op_choice < 4);
        let ready = OrderedRlsState {
            enabled: true,
            forced: true,
            restrictive: true,
            permissive: true,
            saw_downgrade: false,
        };
        assert!(ordered_rls_state_admitted(ready));
        let op = match op_choice {
            0 => OrderedRlsOp::DisableRls,
            1 => OrderedRlsOp::NoForceRls,
            2 => OrderedRlsOp::DropRestrictive,
            _ => OrderedRlsOp::DropPermissive,
        };
        let after = apply_ordered_rls_op(ready, op);
        assert!(!ordered_rls_state_admitted(after));
        // Even re-enabling after a downgrade stays rejected unless cleaned up.
        let reenabled = apply_ordered_rls_op(after, OrderedRlsOp::EnableRls);
        assert!(!ordered_rls_state_admitted(reenabled));
        kani::cover!(op_choice == 0);
        kani::cover!(op_choice == 3);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_schema_passes_static_admission_with_all_roles_and_tables()
    -> Result<(), PgStoreError> {
        let schema = CanonicalPgSchema::build()?;
        assert_eq!(schema.tenant_ddls().len(), 42);
        assert_eq!(schema.resolver_ddl().table(), "tenants");
        assert!(schema.full_ddl().contains("munio_guc_guard"));
        assert!(schema.full_ddl().contains("munio-guc-guard-v1:"));
        assert!(schema.full_ddl().contains("ERRCODE = 'MU001'"));
        assert!(schema.full_ddl().contains("GENERATED ALWAYS AS IDENTITY"));
        assert!(!schema.full_ddl().contains("BIGSERIAL"));
        assert!(
            schema
                .full_ddl()
                .contains("CREATE SCHEMA IF NOT EXISTS \"munio\";")
        );
        assert!(
            schema
                .full_ddl()
                .contains("CREATE TABLE \"munio\".\"tenants\"")
        );
        assert!(
            schema
                .full_ddl()
                .contains("CREATE TABLE \"munio\".\"trust_floor_restore_fences\"")
        );
        assert!(!schema.full_ddl().contains("GRANT  ON TABLE"));

        let table_names: Vec<&str> = CoreTable::ALL.iter().map(|t| t.as_str()).collect();
        validate_schema_admission(
            schema.full_ddl(),
            &table_names,
            RuntimeRole::TENANT_RUNTIME_ROLES,
            &[],
            &[
                &format!(
                    "{GUARD_CTE_PREFIX} SELECT epoch FROM \"munio\".\"trust_floor_versions\" WHERE (SELECT g.ok FROM g)"
                ),
                &format!(
                    "{GUARD_CTE_PREFIX} INSERT INTO \"munio\".\"trust_floor_versions\" SELECT $5 FROM g WHERE g.ok"
                ),
            ],
        )?;
        Ok(())
    }

    #[test]
    fn static_schema_admission_rejects_every_forbidden_mutation() -> Result<(), PgStoreError> {
        let schema = CanonicalPgSchema::build()?;
        let base = schema.full_ddl();
        let tables = ["tenants"];
        let roles = [RuntimeRole::App];

        // 1. Missing FORCE ROW LEVEL SECURITY (also verifies MissingPermissivePolicy is NOT falsely emitted).
        let no_force = base.replace(
            "ALTER TABLE \"munio\".\"tenants\" FORCE ROW LEVEL SECURITY;",
            "-- removed",
        );
        assert!(matches!(
            validate_schema_admission(&no_force, &tables, &roles, &[], &[]),
            Err(PgStoreError::SchemaAdmissionFailed(ref v))
                if v.contains(&SchemaAdmissionViolation::MissingForceRls("tenants".to_owned()))
                    && !v.iter().any(|x| matches!(x, SchemaAdmissionViolation::MissingPermissivePolicy { .. }))
        ));

        // 1b. ALTER TABLE ONLY syntax is recognized for ENABLE/FORCE RLS.
        let with_only = base.replace(
            "ALTER TABLE \"munio\".\"tenants\" ENABLE ROW LEVEL SECURITY;",
            "ALTER TABLE ONLY \"munio\".\"tenants\" ENABLE ROW LEVEL SECURITY;",
        );
        validate_schema_admission(&with_only, &tables, &roles, &[], &[])?;

        // 2. Missing ENABLE ROW LEVEL SECURITY.
        let no_enable = base.replace(
            "ALTER TABLE \"munio\".\"tenants\" ENABLE ROW LEVEL SECURITY;",
            "/* removed */",
        );
        assert!(matches!(
            validate_schema_admission(&no_enable, &tables, &roles, &[], &[]),
            Err(PgStoreError::SchemaAdmissionFailed(ref v))
                if v.contains(&SchemaAdmissionViolation::MissingEnableRls("tenants".to_owned()))
        ));

        // 3. Permissive-only (missing AS RESTRICTIVE) and restrictive-only (missing AS PERMISSIVE).
        let no_restrictive =
            base.replace("CREATE POLICY \"rls_r_tenants_munio_app\"", "-- dropped");
        assert!(matches!(
            validate_schema_admission(&no_restrictive, &tables, &roles, &[], &[]),
            Err(PgStoreError::SchemaAdmissionFailed(ref v))
                if v.contains(&SchemaAdmissionViolation::MissingRestrictivePolicy {
                    table: "tenants".to_owned(),
                    role: "munio_app".to_owned(),
                })
        ));
        let no_permissive = base.replace("CREATE POLICY \"rls_p_tenants_munio_app\"", "-- dropped");
        assert!(matches!(
            validate_schema_admission(&no_permissive, &tables, &roles, &[], &[]),
            Err(PgStoreError::SchemaAdmissionFailed(ref v))
                if v.contains(&SchemaAdmissionViolation::MissingPermissivePolicy {
                    table: "tenants".to_owned(),
                    role: "munio_app".to_owned(),
                })
        ));

        // 4. Policy targeting PUBLIC + COALESCE fallback + missing WITH CHECK + predicate drift.
        let bad_policy = format!(
            "{base}\nCREATE POLICY \"bad_pub\" ON \"munio\".\"tenants\" AS PERMISSIVE FOR ALL TO PUBLIC USING (tenant_id = COALESCE(NULLIF(current_setting('munio.tenant_id', true), '')::uuid, tenant_id));\n"
        );
        assert!(matches!(
            validate_schema_admission(&bad_policy, &tables, &roles, &[], &[]),
            Err(PgStoreError::SchemaAdmissionFailed(ref v))
                if v.iter().any(|x| matches!(x, SchemaAdmissionViolation::PolicyTargetsPublic { .. }))
                    && v.iter().any(|x| matches!(x, SchemaAdmissionViolation::PermissiveFallbackPredicate { .. }))
                    && v.iter().any(|x| matches!(x, SchemaAdmissionViolation::MissingWithCheck { .. }))
        ));

        // 5. Tenant-role policy predicate drift (both USING-only and WITH-CHECK-only drift).
        let drifted = base.replace(
            &format!("USING ({RLS_RESTRICTIVE_TENANT_PREDICATE}) WITH CHECK ({RLS_RESTRICTIVE_TENANT_PREDICATE});"),
            "USING (true) WITH CHECK (true);",
        );
        assert!(matches!(
            validate_schema_admission(&drifted, &tables, &roles, &[], &[]),
            Err(PgStoreError::SchemaAdmissionFailed(ref v))
                if v.iter().any(|x| matches!(x, SchemaAdmissionViolation::PredicateDrift { .. }))
        ));
        let drifted_check_only = base.replace(
            &format!("USING ({RLS_RESTRICTIVE_TENANT_PREDICATE}) WITH CHECK ({RLS_RESTRICTIVE_TENANT_PREDICATE});"),
            &format!("USING ({RLS_RESTRICTIVE_TENANT_PREDICATE}) WITH CHECK (true);"),
        );
        assert!(matches!(
            validate_schema_admission(&drifted_check_only, &tables, &roles, &[], &[]),
            Err(PgStoreError::SchemaAdmissionFailed(ref v))
                if v.iter().any(|x| matches!(x, SchemaAdmissionViolation::PredicateDrift { .. }))
        ));
        let drifted_using_only = base.replace(
            &format!("USING ({RLS_RESTRICTIVE_TENANT_PREDICATE}) WITH CHECK ({RLS_RESTRICTIVE_TENANT_PREDICATE});"),
            &format!("USING (true) WITH CHECK ({RLS_RESTRICTIVE_TENANT_PREDICATE});"),
        );
        assert!(matches!(
            validate_schema_admission(&drifted_using_only, &tables, &roles, &[], &[]),
            Err(PgStoreError::SchemaAdmissionFailed(ref v))
                if v.iter().any(|x| matches!(x, SchemaAdmissionViolation::PredicateDrift { .. }))
        ));

        // 6. Owner-privileged view without security_invoker = true (and positive controls with true/on/1).
        let bad_view = format!(
            "{base}\nCREATE VIEW \"munio\".\"v_tenants\" AS SELECT * FROM \"munio\".\"tenants\";\n"
        );
        assert!(matches!(
            validate_schema_admission(&bad_view, &tables, &roles, &[], &[]),
            Err(PgStoreError::SchemaAdmissionFailed(ref v))
                if v.contains(&SchemaAdmissionViolation::OwnerPrivilegedViewWithoutSecurityInvoker(
                    "v_tenants".to_owned()
                ))
        ));
        for opt in ["true", "on", "1"] {
            let good_view = format!(
                "{base}\nCREATE VIEW \"munio\".\"v_tenants\" WITH (security_invoker = {opt}) AS SELECT * FROM \"munio\".\"tenants\";\n"
            );
            validate_schema_admission(&good_view, &tables, &roles, &[], &[])?;
        }

        // 7. Unadmitted SECURITY DEFINER function, admitted clean function, & admitted functions
        //    calling set_config / SET LOCAL / SET SESSION / EXECUTE.
        let good_sd = format!(
            "{base}\nCREATE FUNCTION \"munio\".\"clean_fn\"() RETURNS integer LANGUAGE plpgsql SECURITY DEFINER AS $$ BEGIN RETURN 1; END; $$;\n"
        );
        validate_schema_admission(&good_sd, &tables, &roles, &["clean_fn"], &[])?;

        let bad_sd = format!(
            "{base}\nCREATE FUNCTION \"munio\".\"evil_fn\"() RETURNS void LANGUAGE plpgsql SECURITY DEFINER AS $$ BEGIN PERFORM set_config('munio.tenant_id', 'x', true); END; $$;\n"
        );
        assert!(matches!(
            validate_schema_admission(&bad_sd, &tables, &roles, &[], &[]),
            Err(PgStoreError::SchemaAdmissionFailed(ref v))
                if v.contains(&SchemaAdmissionViolation::UnadmittedSecurityDefiner("evil_fn".to_owned()))
        ));
        assert!(matches!(
            validate_schema_admission(&bad_sd, &tables, &roles, &["evil_fn"], &[]),
            Err(PgStoreError::SchemaAdmissionFailed(ref v))
                if v.contains(&SchemaAdmissionViolation::AdmittedFunctionMutatesGucOrExecutesDynamicSql(
                    "evil_fn".to_owned()
                ))
        ));
        let bad_set_local = format!(
            "{base}\nCREATE FUNCTION \"munio\".\"local_fn\"() RETURNS void LANGUAGE plpgsql SECURITY DEFINER AS $$ BEGIN SET LOCAL munio.tenant_id = 'x'; END; $$;\n"
        );
        assert!(matches!(
            validate_schema_admission(&bad_set_local, &tables, &roles, &["local_fn"], &[]),
            Err(PgStoreError::SchemaAdmissionFailed(ref v))
                if v.contains(&SchemaAdmissionViolation::AdmittedFunctionMutatesGucOrExecutesDynamicSql(
                    "local_fn".to_owned()
                ))
        ));
        let bad_set_session = format!(
            "{base}\nCREATE FUNCTION \"munio\".\"sess_fn\"() RETURNS void LANGUAGE plpgsql SECURITY DEFINER AS $$ BEGIN SET SESSION work_mem = '4MB'; END; $$;\n"
        );
        assert!(matches!(
            validate_schema_admission(&bad_set_session, &tables, &roles, &["sess_fn"], &[]),
            Err(PgStoreError::SchemaAdmissionFailed(ref v))
                if v.contains(&SchemaAdmissionViolation::AdmittedFunctionMutatesGucOrExecutesDynamicSql(
                    "sess_fn".to_owned()
                ))
        ));
        let bad_exec = format!(
            "{base}\nCREATE FUNCTION \"munio\".\"dyn_fn\"() RETURNS void LANGUAGE plpgsql SECURITY DEFINER AS $$ BEGIN EXECUTE 'SELECT 1'; END; $$;\n"
        );
        assert!(matches!(
            validate_schema_admission(&bad_exec, &tables, &roles, &["dyn_fn"], &[]),
            Err(PgStoreError::SchemaAdmissionFailed(ref v))
                if v.contains(&SchemaAdmissionViolation::AdmittedFunctionMutatesGucOrExecutesDynamicSql(
                    "dyn_fn".to_owned()
                ))
        ));

        // 8. Unguarded protected query template & unreferenced guard CTE.
        assert!(matches!(
            validate_schema_admission(
                base,
                &tables,
                &roles,
                &[],
                &["SELECT tenant_id FROM \"munio\".\"tenants\""],
            ),
            Err(PgStoreError::SchemaAdmissionFailed(ref v))
                if v.contains(&SchemaAdmissionViolation::UnguardedProtectedQueryTemplate(0))
        ));
        assert!(matches!(
            validate_schema_admission(
                base,
                &tables,
                &roles,
                &[],
                &[&format!(
                    "{GUARD_CTE_PREFIX} SELECT tenant_id FROM \"munio\".\"tenants\""
                )],
            ),
            Err(PgStoreError::SchemaAdmissionFailed(ref v))
                if v.contains(&SchemaAdmissionViolation::UnreferencedGuardCte(0))
        ));

        // 9. Ordered downgrades after enable: DISABLE RLS, NO FORCE RLS, DROP POLICY, ALTER POLICY,
        //    ALTER VIEW RESET (security_invoker), ALTER FUNCTION SECURITY DEFINER, and SERIAL column.
        let disabled_after =
            format!("{base}\nALTER TABLE \"munio\".\"tenants\" DISABLE ROW LEVEL SECURITY;\n");
        assert!(matches!(
            validate_schema_admission(&disabled_after, &tables, &roles, &[], &[]),
            Err(PgStoreError::SchemaAdmissionFailed(ref v))
                if v.contains(&SchemaAdmissionViolation::RlsDisabledOrUnforcedAfterEnable(
                    "tenants".to_owned()
                ))
        ));
        let no_force_after =
            format!("{base}\nALTER TABLE \"munio\".\"tenants\" NO FORCE ROW LEVEL SECURITY;\n");
        assert!(matches!(
            validate_schema_admission(&no_force_after, &tables, &roles, &[], &[]),
            Err(PgStoreError::SchemaAdmissionFailed(ref v))
                if v.contains(&SchemaAdmissionViolation::RlsDisabledOrUnforcedAfterEnable(
                    "tenants".to_owned()
                ))
        ));
        let dropped_pol = format!(
            "{base}\nDROP POLICY IF EXISTS \"rls_r_tenants_munio_app\" ON \"munio\".\"tenants\";\n"
        );
        assert!(matches!(
            validate_schema_admission(&dropped_pol, &tables, &roles, &[], &[]),
            Err(PgStoreError::SchemaAdmissionFailed(ref v))
                if v.contains(&SchemaAdmissionViolation::DroppedOrAlteredProtectedPolicy {
                    table: "tenants".to_owned(),
                    policy: "rls_r_tenants_munio_app".to_owned(),
                }) && !v.contains(&SchemaAdmissionViolation::RlsDisabledOrUnforcedAfterEnable(
                    "tenants".to_owned()
                ))
        ));
        let dropped_pol_plain =
            format!("{base}\nDROP POLICY \"rls_r_tenants_munio_app\" ON \"munio\".\"tenants\";\n");
        assert!(matches!(
            validate_schema_admission(&dropped_pol_plain, &tables, &roles, &[], &[]),
            Err(PgStoreError::SchemaAdmissionFailed(ref v))
                if v.contains(&SchemaAdmissionViolation::DroppedOrAlteredProtectedPolicy {
                    table: "tenants".to_owned(),
                    policy: "rls_r_tenants_munio_app".to_owned(),
                })
        ));
        let altered_pol = format!(
            "{base}\nALTER POLICY \"rls_p_tenants_munio_app\" ON \"munio\".\"tenants\" USING (true);\n"
        );
        assert!(matches!(
            validate_schema_admission(&altered_pol, &tables, &roles, &[], &[]),
            Err(PgStoreError::SchemaAdmissionFailed(ref v))
                if v.contains(&SchemaAdmissionViolation::DroppedOrAlteredProtectedPolicy {
                    table: "tenants".to_owned(),
                    policy: "rls_p_tenants_munio_app".to_owned(),
                })
        ));
        // Policies targeting foreign schemas or unprotected tables are ignored.
        let benign_foreign_policies = format!(
            "{base}\n\
             DROP POLICY p_ext ON other_schema.tenants;\n\
             DROP POLICY p_unp ON munio.unprotected_scratch;\n\
             ALTER POLICY p_ext ON other_schema.tenants USING (true);\n\
             ALTER POLICY p_unp ON munio.unprotected_scratch USING (true);\n\
             CREATE POLICY p_ext ON other_schema.tenants TO PUBLIC USING (true);\n\
             CREATE POLICY p_unp ON munio.unprotected_scratch TO PUBLIC USING (true);\n"
        );
        validate_schema_admission(&benign_foreign_policies, &tables, &roles, &[], &[])?;

        for weaken_sql in [
            "ALTER VIEW \"munio\".\"v_tenants\" RESET (security_invoker);",
            "ALTER VIEW \"munio\".\"v_tenants\" SET (security_invoker = false);",
            "ALTER VIEW \"munio\".\"v_tenants\" SET (security_invoker = off);",
            "ALTER VIEW \"munio\".\"v_tenants\" SET (security_invoker = 0);",
        ] {
            let weakened_view = format!("{base}\n{weaken_sql}\n");
            assert!(
                matches!(
                    validate_schema_admission(&weakened_view, &tables, &roles, &[], &[]),
                    Err(PgStoreError::SchemaAdmissionFailed(ref v))
                        if v.contains(&SchemaAdmissionViolation::ViewSecurityInvokerWeakened(
                            "v_tenants".to_owned()
                        ))
                ),
                "expected ViewSecurityInvokerWeakened for `{weaken_sql}`"
            );
        }
        // Re-enabling after DISABLE still fails via ordered_rls_state_admitted.
        let disable_then_reenable = format!(
            "{base}\nALTER TABLE \"munio\".\"tenants\" DISABLE ROW LEVEL SECURITY;\n\
             ALTER TABLE \"munio\".\"tenants\" ENABLE ROW LEVEL SECURITY;\n"
        );
        assert!(matches!(
            validate_schema_admission(&disable_then_reenable, &tables, &roles, &[], &[]),
            Err(PgStoreError::SchemaAdmissionFailed(ref v))
                if v.contains(&SchemaAdmissionViolation::RlsDisabledOrUnforcedAfterEnable(
                    "tenants".to_owned()
                ))
        ));
        // Missing ENABLE without any downgrade must NOT emit RlsDisabledOrUnforcedAfterEnable.
        let no_enable = base.replace(
            "ALTER TABLE \"munio\".\"tenants\" ENABLE ROW LEVEL SECURITY;",
            "",
        );
        assert!(matches!(
            validate_schema_admission(&no_enable, &tables, &roles, &[], &[]),
            Err(PgStoreError::SchemaAdmissionFailed(ref v))
                if v.contains(&SchemaAdmissionViolation::MissingEnableRls("tenants".to_owned()))
                    && !v.contains(&SchemaAdmissionViolation::RlsDisabledOrUnforcedAfterEnable(
                        "tenants".to_owned()
                    ))
        ));
        let altered_fn = format!(
            "{base}\nALTER FUNCTION \"munio\".\"munio_guc_guard\"(TEXT, TEXT, BIGINT, TEXT) SECURITY DEFINER;\n"
        );
        assert!(matches!(
            validate_schema_admission(&altered_fn, &tables, &roles, &[], &[]),
            Err(PgStoreError::SchemaAdmissionFailed(ref v))
                if v.contains(&SchemaAdmissionViolation::UnadmittedSecurityDefiner(
                    "munio_guc_guard".to_owned()
                ))
        ));
        let serial_tbl =
            format!("{base}\nCREATE TABLE \"munio\".\"legacy_seq\" (id BIGSERIAL PRIMARY KEY);\n");
        assert!(matches!(
            validate_schema_admission(&serial_tbl, &tables, &roles, &[], &[]),
            Err(PgStoreError::SchemaAdmissionFailed(ref v))
                if v.contains(&SchemaAdmissionViolation::ForbiddenSerialColumn {
                    table: "legacy_seq".to_owned()
                })
        ));
        Ok(())
    }

    #[test]
    fn sql_splitter_and_predicate_helpers_cover_all_lexical_edge_cases() {
        let stmts = split_sql_statements(
            "-- header; comment\nSELECT 'it''s;ok'; /* block; comment */ CREATE FUNCTION f() AS $$ BEGIN; END; $$; ; SELECT 2 -- trailing",
        );
        assert_eq!(stmts.len(), 3);
        assert_eq!(stmts[0], "SELECT 'it''s;ok'");
        assert!(stmts[1].contains("$$ BEGIN; END; $$"));
        assert_eq!(stmts[2], "SELECT 2");
        assert_eq!(split_sql_statements("SELECT 1;   "), vec!["SELECT 1"]);
        assert_eq!(
            split_sql_statements("SELECT /* unterminated"),
            vec!["SELECT"]
        );
        assert_eq!(
            split_sql_statements("SELECT 'unterminated"),
            vec!["SELECT 'unterminated"]
        );
        assert_eq!(
            split_sql_statements("SELECT $$unterminated"),
            vec!["SELECT $$unterminated"]
        );

        assert_eq!(
            extract_balanced_paren_after("USING(a = b)", "using"),
            Some("a = b".to_owned())
        );
        assert_eq!(
            extract_balanced_paren_after("USING (a = (b))", "using"),
            Some("a = (b)".to_owned())
        );

        assert!(has_fallback_predicate("COALESCE(x, y)"));
        assert!(has_fallback_predicate("COALESCE (x, y)"));
        assert!(has_fallback_predicate("tenant_id IS NULL OR tenant_id = x"));
        assert!(has_fallback_predicate(
            "x = 1 OR current_setting('munio.t') = '1'"
        ));
        assert!(!has_fallback_predicate(RLS_RESTRICTIVE_TENANT_PREDICATE));

        // Direct guard-CTE consumption helper coverage: unconditional InitPlan for
        // SELECT/UPDATE/DELETE and sole-source `FROM g WHERE g.ok` for INSERT; table-joined
        // `, g` / `USING g` forms MUST be rejected because PostgreSQL skips them on 0-row scans.
        assert!(template_consumes_guard_cte(
            "with g as (x) select 1 from other where (select g.ok from g)",
            "with g as (x)"
        ));
        assert!(template_consumes_guard_cte(
            "with g as (x) update other set a = 1 where (select g.ok from g)",
            "with g as (x)"
        ));
        assert!(template_consumes_guard_cte(
            "with g as (x) delete from other where (select g.ok from g)",
            "with g as (x)"
        ));
        assert!(template_consumes_guard_cte(
            "with g as (x) insert into other select 1 from g where g.ok",
            "with g as (x)"
        ));
        assert!(!template_consumes_guard_cte(
            "with g as (x) insert into other select 1 from other2, g where g.ok",
            "with g as (x)"
        ));
        assert!(!template_consumes_guard_cte(
            "with g as (x) select 1 from other where g.ok",
            "with g as (x)"
        ));
        assert!(!template_consumes_guard_cte(
            "with g as (x) select 1 from other, g where g.ok",
            "with g as (x)"
        ));
        assert!(!template_consumes_guard_cte(
            "with g as (x) update other set a = 1 from g where g.ok",
            "with g as (x)"
        ));
        assert!(!template_consumes_guard_cte(
            "with g as (x) delete from other using g where g.ok",
            "with g as (x)"
        ));
        assert!(!template_consumes_guard_cte(
            "with g as (x) select 1 from other g where g.ok",
            "with g as (x)"
        ));
        assert!(!template_consumes_guard_cte(
            "select 1 from other where (select g.ok from g)",
            "with g as (x)"
        ));

        // Direct ordered RLS state and policy-drop helper coverage.
        let full_state = OrderedRlsState {
            enabled: true,
            forced: true,
            restrictive: true,
            permissive: true,
            saw_downgrade: false,
        };
        assert!(ordered_rls_state_admitted(full_state));
        assert!(!ordered_rls_state_admitted(OrderedRlsState {
            enabled: false,
            ..full_state
        }));
        assert!(!ordered_rls_state_admitted(OrderedRlsState {
            forced: false,
            ..full_state
        }));
        assert!(!ordered_rls_state_admitted(OrderedRlsState {
            restrictive: false,
            ..full_state
        }));
        assert!(!ordered_rls_state_admitted(OrderedRlsState {
            permissive: false,
            ..full_state
        }));
        assert!(!ordered_rls_state_admitted(OrderedRlsState {
            saw_downgrade: true,
            ..full_state
        }));
        let drop_p = record_policy_drop(full_state, false, true);
        assert!(drop_p.restrictive && !drop_p.permissive && drop_p.saw_downgrade);
        let drop_r = record_policy_drop(full_state, true, false);
        assert!(!drop_r.restrictive && drop_r.permissive && drop_r.saw_downgrade);
        let drop_both = record_policy_drop(full_state, true, true);
        assert!(!drop_both.restrictive && drop_both.permissive && drop_both.saw_downgrade);

        // Direct pg_decompiled_predicate_is_canonical coverage.
        assert!(pg_decompiled_predicate_is_canonical(
            "((tenant_id)::text = nullif(current_setting('munio.tenant_id'::text, true), ''::text))"
        ));
        assert!(!pg_decompiled_predicate_is_canonical(
            "(other_col = nullif(current_setting('munio.tenant_id', true), ''))"
        ));
        assert!(!pg_decompiled_predicate_is_canonical(
            "(fake_tenant_id = nullif(current_setting('munio.tenant_id', true), ''))"
        ));
        assert!(!pg_decompiled_predicate_is_canonical(
            "(tenant_id = nullif(current_setting('other.guc', true), ''))"
        ));
        assert!(!pg_decompiled_predicate_is_canonical(
            "(tenant_id = current_setting('munio.tenant_id', true))"
        ));
        assert!(!pg_decompiled_predicate_is_canonical(
            "tenant_id IS NOT NULL"
        ));
        assert!(!pg_decompiled_predicate_is_canonical(
            "(tenant_id = COALESCE(nullif(current_setting('munio.tenant_id', true), ''), 'fallback'))"
        ));
    }

    #[test]
    fn table_rls_posture_core_requires_every_invariant() {
        let ok = TableRlsPosture {
            enable_rls: true,
            force_rls: true,
            has_restrictive: true,
            has_permissive: true,
            targets_public: false,
            has_with_check: true,
            has_fallback_predicate: false,
            predicate_matches: true,
        };
        assert!(table_rls_posture_core(ok));
        assert!(!table_rls_posture_core(TableRlsPosture {
            enable_rls: false,
            ..ok
        }));
        assert!(!table_rls_posture_core(TableRlsPosture {
            force_rls: false,
            ..ok
        }));
        assert!(!table_rls_posture_core(TableRlsPosture {
            has_restrictive: false,
            ..ok
        }));
        assert!(!table_rls_posture_core(TableRlsPosture {
            has_permissive: false,
            ..ok
        }));
        assert!(!table_rls_posture_core(TableRlsPosture {
            targets_public: true,
            ..ok
        }));
        assert!(!table_rls_posture_core(TableRlsPosture {
            has_with_check: false,
            ..ok
        }));
        assert!(!table_rls_posture_core(TableRlsPosture {
            has_fallback_predicate: true,
            ..ok
        }));
        assert!(!table_rls_posture_core(TableRlsPosture {
            predicate_matches: false,
            ..ok
        }));
    }

    struct CatalogStubConn {
        health: crate::wire::ConnectionHealth,
        responses: Vec<Result<crate::wire::QueryResult, PgStoreError>>,
    }

    impl CatalogStubConn {
        fn with_catalog_responses(
            catalog: Vec<Result<crate::wire::QueryResult, PgStoreError>>,
        ) -> Result<VerifiedRoleConnection<Self>, PgStoreError> {
            let mut responses = vec![
                Ok(crate::wire::QueryResult::default()),
                Ok(crate::wire::QueryResult {
                    rows: vec![crate::wire::PgRow::new(vec![
                        Some("700".to_owned()),
                        Some("10".to_owned()),
                    ])],
                    command_tag: "SELECT 1".to_owned(),
                }),
                Ok(crate::wire::QueryResult {
                    rows: vec![crate::wire::PgRow::new(vec![
                        Some("700".to_owned()),
                        Some("10".to_owned()),
                    ])],
                    command_tag: "SELECT 1".to_owned(),
                }),
                Ok(crate::wire::QueryResult::default()),
                Ok(crate::wire::QueryResult {
                    rows: vec![crate::wire::PgRow::new(vec![
                        Some("munio_app".to_owned()),
                        Some("munio_app".to_owned()),
                        Some("f".to_owned()),
                        Some("f".to_owned()),
                        Some("f".to_owned()),
                        Some("f".to_owned()),
                    ])],
                    command_tag: "SELECT 1".to_owned(),
                }),
                Ok(crate::wire::QueryResult::default()),
                Ok(crate::wire::QueryResult {
                    rows: vec![crate::wire::PgRow::new(vec![Some("0".to_owned())])],
                    command_tag: "SELECT 1".to_owned(),
                }),
            ];
            responses.extend(catalog);
            VerifiedRoleConnection::establish(
                Self {
                    health: crate::wire::ConnectionHealth::Healthy,
                    responses,
                },
                RuntimeRole::App,
            )
        }
    }

    impl crate::wire::PgConnection for CatalogStubConn {
        fn health(&self) -> crate::wire::ConnectionHealth {
            self.health
        }

        fn mark_poisoned(&mut self) {
            self.health = crate::wire::ConnectionHealth::Poisoned;
        }

        fn query_simple(&mut self, _sql: &str) -> Result<crate::wire::QueryResult, PgStoreError> {
            if self.health == crate::wire::ConnectionHealth::Poisoned {
                return Err(PgStoreError::ConnectionPoisoned);
            }
            if self.responses.is_empty() {
                return Err(PgStoreError::TransportIo(
                    "exhausted catalog stub".to_owned(),
                ));
            }
            self.responses.remove(0)
        }

        fn query_params(
            &mut self,
            _sql: &str,
            _params: &[Option<&str>],
        ) -> Result<crate::wire::QueryResult, PgStoreError> {
            self.query_simple("")
        }

        fn backend_pid(&self) -> u32 {
            700
        }

        fn server_version(&self) -> Option<crate::wire::PgServerVersion> {
            Some(crate::wire::PgServerVersion {
                major: 17,
                minor: 12,
                is_prerelease: false,
            })
        }
    }

    #[test]
    fn verify_installed_catalog_rls_posture_validates_happy_and_drifted_catalogs()
    -> Result<(), PgStoreError> {
        let canonical = "(tenant_id = (NULLIF(current_setting('munio.tenant_id'::text, true), ''::text))::uuid)";
        assert!(pg_decompiled_predicate_is_canonical(canonical));
        assert!(!pg_decompiled_predicate_is_canonical(
            "COALESCE(tenant_id, current_setting('munio.tenant_id', true))"
        ));

        // 1. Happy path: protected tables enabled+forced, restrictive+permissive canonical policies,
        // unprotected table skipped, security_invoker views (true/on/1), admitted SECURITY DEFINER fn.
        let mut healthy = CatalogStubConn::with_catalog_responses(vec![
            Ok(crate::wire::QueryResult {
                rows: vec![
                    crate::wire::PgRow::new(vec![
                        Some("tenants".to_owned()),
                        Some("t".to_owned()),
                        Some("true".to_owned()),
                    ]),
                    crate::wire::PgRow::new(vec![
                        Some("audit_events".to_owned()),
                        Some("true".to_owned()),
                        Some("t".to_owned()),
                    ]),
                ],
                command_tag: "SELECT 2".to_owned(),
            }),
            Ok(crate::wire::QueryResult {
                rows: vec![
                    crate::wire::PgRow::new(vec![
                        Some("unprotected_meta".to_owned()),
                        Some("rls_ignored".to_owned()),
                        Some("t".to_owned()),
                        Some("*".to_owned()),
                        Some("public".to_owned()),
                        Some("true".to_owned()),
                        Some(String::new()),
                    ]),
                    crate::wire::PgRow::new(vec![
                        Some("tenants".to_owned()),
                        Some("rls_r_tenants_app".to_owned()),
                        Some("f".to_owned()),
                        Some("*".to_owned()),
                        Some("munio_app".to_owned()),
                        Some(canonical.to_owned()),
                        Some(canonical.to_owned()),
                    ]),
                    crate::wire::PgRow::new(vec![
                        Some("tenants".to_owned()),
                        Some("rls_p_tenants_app".to_owned()),
                        Some("t".to_owned()),
                        Some("*".to_owned()),
                        Some("munio_app".to_owned()),
                        Some(canonical.to_owned()),
                        Some(canonical.to_owned()),
                    ]),
                    crate::wire::PgRow::new(vec![
                        Some("audit_events".to_owned()),
                        Some("rls_r_audit_app".to_owned()),
                        Some("f".to_owned()),
                        Some("r".to_owned()),
                        Some("munio_app".to_owned()),
                        Some(canonical.to_owned()),
                        Some(String::new()),
                    ]),
                    crate::wire::PgRow::new(vec![
                        Some("audit_events".to_owned()),
                        Some("rls_p_audit_app".to_owned()),
                        Some("true".to_owned()),
                        Some("r".to_owned()),
                        Some("munio_app".to_owned()),
                        Some(canonical.to_owned()),
                        Some(String::new()),
                    ]),
                ],
                command_tag: "SELECT 5".to_owned(),
            }),
            Ok(crate::wire::QueryResult {
                rows: vec![
                    crate::wire::PgRow::new(vec![
                        Some("v_one".to_owned()),
                        Some("security_invoker=true".to_owned()),
                    ]),
                    crate::wire::PgRow::new(vec![
                        Some("v_two".to_owned()),
                        Some("security_invoker = on".to_owned()),
                    ]),
                    crate::wire::PgRow::new(vec![
                        Some("v_three".to_owned()),
                        Some("security_invoker=1".to_owned()),
                    ]),
                ],
                command_tag: "SELECT 3".to_owned(),
            }),
            Ok(crate::wire::QueryResult {
                rows: vec![crate::wire::PgRow::new(vec![Some(
                    "munio_resolve_tenant_context".to_owned(),
                )])],
                command_tag: "SELECT 1".to_owned(),
            }),
        ])?;
        verify_installed_catalog_rls_posture(
            &mut healthy,
            &["tenants", "audit_events"],
            &[RuntimeRole::App],
            &["munio_resolve_tenant_context"],
        )?;

        // 2. Drifted catalog exercising every single violation branch.
        let mut drifted = CatalogStubConn::with_catalog_responses(vec![
            Ok(crate::wire::QueryResult {
                rows: vec![crate::wire::PgRow::new(vec![
                    Some("tenants".to_owned()),
                    Some("f".to_owned()),
                    Some("f".to_owned()),
                ])],
                command_tag: "SELECT 1".to_owned(),
            }),
            Ok(crate::wire::QueryResult {
                rows: vec![
                    crate::wire::PgRow::new(vec![
                        Some("tenants".to_owned()),
                        Some("bad_pub".to_owned()),
                        Some("t".to_owned()),
                        Some("*".to_owned()),
                        Some("public".to_owned()),
                        Some("COALESCE(tenant_id, '0') = '0'".to_owned()),
                        Some(String::new()),
                    ]),
                    crate::wire::PgRow::new(vec![
                        Some("tenants".to_owned()),
                        Some("drifted_app".to_owned()),
                        Some("t".to_owned()),
                        Some("*".to_owned()),
                        Some("munio_app".to_owned()),
                        Some("true".to_owned()),
                        Some("true".to_owned()),
                    ]),
                    crate::wire::PgRow::new(vec![
                        Some("tenants".to_owned()),
                        Some("drifted_check_only".to_owned()),
                        Some("t".to_owned()),
                        Some("*".to_owned()),
                        Some("munio_app".to_owned()),
                        Some(canonical.to_owned()),
                        Some("true".to_owned()),
                    ]),
                    crate::wire::PgRow::new(vec![
                        Some("tenants".to_owned()),
                        Some("drifted_qual_only".to_owned()),
                        Some("f".to_owned()),
                        Some("*".to_owned()),
                        Some("munio_app".to_owned()),
                        Some("true".to_owned()),
                        Some(canonical.to_owned()),
                    ]),
                ],
                command_tag: "SELECT 4".to_owned(),
            }),
            Ok(crate::wire::QueryResult {
                rows: vec![crate::wire::PgRow::new(vec![
                    Some("v_unsafe".to_owned()),
                    Some(String::new()),
                ])],
                command_tag: "SELECT 1".to_owned(),
            }),
            Ok(crate::wire::QueryResult {
                rows: vec![crate::wire::PgRow::new(vec![Some(
                    "rogue_definer".to_owned(),
                )])],
                command_tag: "SELECT 1".to_owned(),
            }),
        ])?;
        let err = verify_installed_catalog_rls_posture(
            &mut drifted,
            &["tenants", "audit_events"],
            &[RuntimeRole::App],
            &["munio_resolve_tenant_context"],
        );
        let Err(PgStoreError::CatalogVerificationFailed(issues)) = err else {
            return Err(PgStoreError::WireProtocol(
                "expected CatalogVerificationFailed".to_owned(),
            ));
        };
        for expected in [
            "missing from catalog",
            "relrowsecurity=false",
            "relforcerowsecurity=false",
            "targets PUBLIC",
            "uses fallback predicate",
            "omits WITH CHECK",
            "drifted from canonical tenant predicate",
            "policy `drifted_check_only` on `munio.tenants` drifted from canonical tenant predicate",
            "policy `drifted_qual_only` on `munio.tenants` drifted from canonical tenant predicate",
            "missing restrictive policy",
            "missing permissive policy",
            "lacks security_invoker=true",
            "unadmitted SECURITY DEFINER function",
        ] {
            assert!(
                issues.iter().any(|i| i.contains(expected)),
                "missing expected issue `{expected}` in {issues:?}"
            );
        }
        Ok(())
    }
}

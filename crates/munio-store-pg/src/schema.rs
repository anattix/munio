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
use crate::roles::{CoreTable, RoleOperation, RuntimeRole, admitted_operations};

/// Canonical PostgreSQL schema name owning all Munio tables and guard functions.
pub const MUNIO_SCHEMA: &str = "munio";

/// Canonical materialized CTE prefix that MUST open every protected query template.
pub const GUARD_CTE_PREFIX: &str =
    "WITH g AS MATERIALIZED (SELECT munio.munio_guc_guard($1, $2, $3, $4))";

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
    /// bundles for all 7 tenant runtime roles across all 5 core tables, the `munio_resolver`
    /// tenant-discovery RLS bundle, least-privilege role grants, and `munio.munio_guc_guard`.
    ///
    /// # Errors
    ///
    /// Returns [`PgStoreError::RlsDdl`] if any generated RLS bundle or uniqueness check fails.
    pub fn build() -> Result<Self, PgStoreError> {
        let mut tenant_ddls = Vec::new();
        for &table in CoreTable::ALL {
            for &role in RuntimeRole::TENANT_RUNTIME_ROLES {
                let restrictive_name = format!("rls_restrict_{}_{}", table.as_str(), role.as_str());
                let permissive_name = format!("rls_permit_{}_{}", table.as_str(), role.as_str());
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
            "rls_restrict_tenants_munio_resolver",
            "rls_permit_tenants_munio_resolver",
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

    /// Return all generated [`TenantRlsDdl`] bundles (`5 tables x 7 tenant runtime roles = 35`).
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
        "CREATE TABLE \"munio\".\"outbox_events\" (\n\
         \x20\x20tenant_id UUID NOT NULL REFERENCES \"munio\".\"tenants\" (tenant_id),\n\
         \x20\x20event_id TEXT NOT NULL,\n\
         \x20\x20event_kind TEXT NOT NULL,\n\
         \x20\x20payload_digest TEXT NOT NULL,\n\
         \x20\x20status TEXT NOT NULL,\n\
         \x20\x20expires_at_unix_secs BIGINT NOT NULL,\n\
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
         \x20\x20seq BIGSERIAL NOT NULL,\n\
         \x20\x20PRIMARY KEY (tenant_id, receipt_id)\n\
         );\n",
    );
    out
}

/// Render the `SECURITY INVOKER` `munio.munio_guc_guard` function verifying all 8 canonical
/// `ContextGucStatement::ALL` GUCs against `expected_digest`, emitting a structured `RAISE LOG`
/// line for journal reconciliation, and raising SQLSTATE `MU001` on mismatch.
#[must_use]
pub fn render_guc_guard_function_sql() -> String {
    let mut guc_exprs = Vec::with_capacity(ContextGucStatement::ALL.len());
    for stmt in ContextGucStatement::ALL {
        guc_exprs.push(format!(
            "COALESCE(pg_catalog.current_setting('{}', true), '')",
            stmt.guc_name()
        ));
    }
    let concat_body = guc_exprs.join(" || '|' || ");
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
         \x20\x20\x20\x20\x20\x20pg_catalog.convert_to(guard_salt || '|' || {concat_body}, 'UTF8')\n\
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

    let mut enabled_tables: BTreeSet<String> = BTreeSet::new();
    let mut forced_tables: BTreeSet<String> = BTreeSet::new();
    let mut restrictive_roles: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut permissive_roles: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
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

        // ALTER TABLE [ONLY] <name> ENABLE/FORCE ROW LEVEL SECURITY
        if let ["alter", "table", rest @ ..] = words.as_slice() {
            let rest = match rest {
                ["only", tail @ ..] => tail,
                _ => rest,
            };
            if let [tbl_tok, action @ ..] = rest {
                let table = strip_ident_quotes(tbl_tok).to_owned();
                if action == ["enable", "row", "level", "security"] {
                    enabled_tables.insert(table);
                } else if action == ["force", "row", "level", "security"] {
                    forced_tables.insert(table);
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
            let table = strip_ident_quotes(tbl_tok).to_owned();
            if !protected_set.contains(&table) {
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
                        restrictive_roles
                            .entry(table.clone())
                            .or_default()
                            .insert(role.clone());
                    } else {
                        permissive_roles
                            .entry(table.clone())
                            .or_default()
                            .insert(role.clone());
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

    for &table in protected_tables {
        let lower_table = table.to_ascii_lowercase();
        let has_enable = enabled_tables.contains(&lower_table);
        let has_force = forced_tables.contains(&lower_table);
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
                if violations.is_empty() {
                    violations.push(SchemaAdmissionViolation::PredicateDrift {
                        table: lower_table.clone(),
                        policy: role_name.to_owned(),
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
        }
    }

    if violations.is_empty() {
        Ok(())
    } else {
        Err(PgStoreError::SchemaAdmissionFailed(violations))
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
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_schema_passes_static_admission_with_all_roles_and_tables()
    -> Result<(), PgStoreError> {
        let schema = CanonicalPgSchema::build()?;
        assert_eq!(schema.tenant_ddls().len(), 35);
        assert_eq!(schema.resolver_ddl().table(), "tenants");
        assert!(schema.full_ddl().contains("munio_guc_guard"));
        assert!(schema.full_ddl().contains("ERRCODE = 'MU001'"));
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
        assert!(!schema.full_ddl().contains("GRANT  ON TABLE"));

        let table_names: Vec<&str> = CoreTable::ALL.iter().map(|t| t.as_str()).collect();
        validate_schema_admission(
            schema.full_ddl(),
            &table_names,
            RuntimeRole::TENANT_RUNTIME_ROLES,
            &[],
            &[&format!(
                "{GUARD_CTE_PREFIX} SELECT epoch FROM \"munio\".\"trust_floor_versions\""
            )],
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
        let no_restrictive = base.replace(
            "CREATE POLICY \"rls_restrict_tenants_munio_app\"",
            "-- dropped",
        );
        assert!(matches!(
            validate_schema_admission(&no_restrictive, &tables, &roles, &[], &[]),
            Err(PgStoreError::SchemaAdmissionFailed(ref v))
                if v.contains(&SchemaAdmissionViolation::MissingRestrictivePolicy {
                    table: "tenants".to_owned(),
                    role: "munio_app".to_owned(),
                })
        ));
        let no_permissive = base.replace(
            "CREATE POLICY \"rls_permit_tenants_munio_app\"",
            "-- dropped",
        );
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

        // 8. Unguarded protected query template.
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
}

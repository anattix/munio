//! Canonical PostgreSQL schema generation (`munio` schema, core tables, per-role RLS bundles,
//! `munio_guc_guard` function) and static schema-admission validation.
//!
//! Because Munio is in pre-`v0.1.0` development, this module emits one clean canonical schema
//! definition with zero stacked legacy migration chains. Every DDL script and every protected
//! query template must pass [`validate_schema_admission`] before deployment.

use std::collections::{BTreeMap, BTreeSet};

use munio_contracts::tenancy::{
    ContextGucStatement, RLS_RESTRICTIVE_TENANT_PREDICATE,
    RLS_RESTRICTIVE_TENANT_PREDICATE_PG_NORMALIZED, ResolverLookupScope, ResolverRlsDdl,
    TenantRlsDdl, validate_table_policy_uniqueness,
};

use crate::error::PgStoreError;
use crate::roles::{
    CoreTable, RoleOperation, RuntimeRole, VerifiedRoleConnection, admitted_operations,
};
use crate::tenant_tx::QueryTemplate;
use crate::wire::PgConnection;

/// Canonical PostgreSQL schema name owning all Munio tables and guard functions.
pub const MUNIO_SCHEMA: &str = "munio";

/// Canonical materialized CTE prefix that MUST open every protected query template.
pub const GUARD_CTE_PREFIX: &str = "WITH g AS MATERIALIZED (SELECT munio.munio_guc_guard($1::text, $2::text, $3::bigint, $4::text, $5::text) AS ok)";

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
    /// An admitted `SECURITY DEFINER` function omits `SET search_path = pg_catalog`.
    AdmittedFunctionMissingPinnedSearchPath(String),
    /// A protected query template does not open with [`GUARD_CTE_PREFIX`].
    UnguardedProtectedQueryTemplate(usize),
    /// A protected query template opens with [`GUARD_CTE_PREFIX`] but does not gate
    /// unconditionally on CTE `g` (`FROM g WHERE g.ok` as sole source for `INSERT`, or scalar
    /// `InitPlan` `(SELECT g.ok FROM g)` for `SELECT`/`UPDATE`/`DELETE`), allowing PostgreSQL to
    /// skip guard evaluation on 0-row or RLS-filtered scans.
    UnreferencedGuardCte(usize),
    /// A protected query template is not a member of the closed [`QueryTemplate::ALL`] registry.
    UnadmittedQueryTemplate(usize),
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
    /// A DDL script failed lexical parsing (for example unterminated literal, identifier,
    /// dollar-quoted block, or nested block comment).
    MalformedSql(String),
    /// A DDL statement targeting schema `munio` or a protected table is not an explicitly
    /// admitted form (for example multi-action `ALTER TABLE`, `ALTER TABLE IF EXISTS`, `RENAME`,
    /// `DROP TABLE`, `DROP SCHEMA`, or re-creating a protected table).
    UnrecognizedDdl(String),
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
         \x20\x20arg_digest TEXT,\n\
         \x20\x20tx_nonce TEXT\n\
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
         \x20\x20\x20\x20tx_nonce,\n\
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
         REVOKE ALL ON FUNCTION \"munio\".\"munio_guc_guard\"(TEXT, TEXT, BIGINT, TEXT, TEXT) FROM PUBLIC;\n"
    );
    for &role in RuntimeRole::TENANT_RUNTIME_ROLES {
        sql.push_str(&format!(
            "GRANT EXECUTE ON FUNCTION \"munio\".\"munio_guc_guard\"(TEXT, TEXT, BIGINT, TEXT, TEXT) TO \"{}\";\n",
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

#[derive(Debug, Clone, PartialEq, Eq)]
enum SqlToken {
    Word(String),
    QuotedIdent(String),
    StringLit(String),
    DollarString(String),
    Punct(char),
}

impl SqlToken {
    fn is_kw(&self, kw: &str) -> bool {
        matches!(self, Self::Word(w) if w.eq_ignore_ascii_case(kw))
    }

    fn ident_lower(&self) -> Option<String> {
        match self {
            Self::Word(s) | Self::QuotedIdent(s) => Some(s.to_ascii_lowercase()),
            Self::StringLit(_) | Self::DollarString(_) | Self::Punct(_) => None,
        }
    }

    fn is_punct(&self, p: char) -> bool {
        matches!(self, Self::Punct(c) if *c == p)
    }
}

/// Detect a valid PostgreSQL dollar-quote delimiter at the start of `s`: either `$$` or
/// `$tag$` where `tag` begins with an ASCII letter or `_` and continues with ASCII alphanumerics
/// or `_`. Positional parameters such as `$1` are never treated as dollar-quote delimiters.
fn parse_dollar_tag(s: &str) -> Option<&str> {
    let bytes = s.as_bytes();
    if bytes.first() != Some(&b'$') {
        return None;
    }
    if bytes.get(1) == Some(&b'$') {
        return Some(&s[..2]);
    }
    let first_tag = *bytes.get(1)?;
    if !(first_tag.is_ascii_alphabetic() || first_tag == b'_') {
        return None;
    }
    for (i, &b) in bytes.iter().enumerate().skip(2) {
        if b == b'$' {
            return Some(&s[..=i]);
        }
        if !(b.is_ascii_alphanumeric() || b == b'_') {
            return None;
        }
    }
    None
}

/// Lexical scanner for PostgreSQL DDL scripts handling `--` line comments, nested `/* ... */`
/// block comments, double-quoted identifiers (`"..."` with `""` escapes), single-quoted and
/// `E'...'` escape string literals, and arbitrary `$tag$...$tag$` dollar-quoted blocks.
///
/// Fails closed on any unterminated lexical construct.
fn lex_sql_script(script: &str) -> Result<Vec<Vec<SqlToken>>, String> {
    let mut statements = Vec::new();
    let mut current = Vec::new();
    let mut rest = script;

    while !rest.is_empty() {
        if let Some(ch) = rest.chars().next()
            && ch.is_ascii_whitespace()
        {
            rest = &rest[ch.len_utf8()..];
            continue;
        }
        if let Some(after) = rest.strip_prefix("--") {
            rest = match after.split_once('\n') {
                Some((_, tail)) => tail,
                None => "",
            };
            continue;
        }
        if let Some(mut after) = rest.strip_prefix("/*") {
            let mut depth = 1usize;
            while depth > 0 {
                if after.is_empty() {
                    return Err("unterminated block comment".to_owned());
                }
                if let Some(tail) = after.strip_prefix("/*") {
                    depth += 1;
                    after = tail;
                } else if let Some(tail) = after.strip_prefix("*/") {
                    depth -= 1;
                    after = tail;
                } else if let Some(ch) = after.chars().next() {
                    after = &after[ch.len_utf8()..];
                }
            }
            rest = after;
            continue;
        }
        if let Some(mut after) = rest.strip_prefix('"') {
            let mut ident = String::new();
            let mut closed = false;
            while !after.is_empty() {
                if let Some((chunk, tail)) = after.split_once('"') {
                    ident.push_str(chunk);
                    if let Some(escaped_tail) = tail.strip_prefix('"') {
                        ident.push('"');
                        after = escaped_tail;
                    } else {
                        rest = tail;
                        closed = true;
                        break;
                    }
                } else {
                    break;
                }
            }
            if !closed {
                return Err("unterminated quoted identifier".to_owned());
            }
            current.push(SqlToken::QuotedIdent(ident));
            continue;
        }
        if let Some(mut after) = rest.strip_prefix("E'").or_else(|| rest.strip_prefix("e'")) {
            let mut body = String::new();
            let mut closed = false;
            while let Some(ch) = after.chars().next() {
                let tail = &after[ch.len_utf8()..];
                if ch == '\\' {
                    if let Some(escaped) = tail.chars().next() {
                        body.push(escaped);
                        after = &tail[escaped.len_utf8()..];
                    } else {
                        return Err("unterminated escape string literal".to_owned());
                    }
                } else if ch == '\'' {
                    if let Some(doubled_tail) = tail.strip_prefix('\'') {
                        body.push('\'');
                        after = doubled_tail;
                    } else {
                        rest = tail;
                        closed = true;
                        break;
                    }
                } else {
                    body.push(ch);
                    after = tail;
                }
            }
            if !closed {
                return Err("unterminated escape string literal".to_owned());
            }
            current.push(SqlToken::StringLit(body));
            continue;
        }
        if let Some(mut after) = rest.strip_prefix('\'') {
            let mut body = String::new();
            let mut closed = false;
            while !after.is_empty() {
                if let Some((chunk, tail)) = after.split_once('\'') {
                    body.push_str(chunk);
                    if let Some(escaped_tail) = tail.strip_prefix('\'') {
                        body.push('\'');
                        after = escaped_tail;
                    } else {
                        rest = tail;
                        closed = true;
                        break;
                    }
                } else {
                    break;
                }
            }
            if !closed {
                return Err("unterminated string literal".to_owned());
            }
            current.push(SqlToken::StringLit(body));
            continue;
        }
        if rest.starts_with('$') {
            if let Some(tag) = parse_dollar_tag(rest) {
                let after_open = &rest[tag.len()..];
                let Some((body, tail)) = after_open.split_once(tag) else {
                    return Err(format!("unterminated dollar-quoted block `{tag}`"));
                };
                current.push(SqlToken::DollarString(body.to_owned()));
                rest = tail;
                continue;
            }
            let (dollar_and_digits, tail) = match rest
                .char_indices()
                .skip(1)
                .find(|&(_, c)| !c.is_ascii_digit())
            {
                Some((idx, _)) => rest.split_at(idx),
                None => (rest, ""),
            };
            if dollar_and_digits.len() > 1 {
                current.push(SqlToken::Word(dollar_and_digits.to_owned()));
                rest = tail;
            } else {
                current.push(SqlToken::Punct('$'));
                rest = &rest[1..];
            }
            continue;
        }
        if let Some(ch) = rest.chars().next() {
            if ch == ';' {
                if !current.is_empty() {
                    statements.push(std::mem::take(&mut current));
                }
                rest = &rest[1..];
            } else if ch.is_ascii_alphanumeric() || ch == '_' {
                let end = rest
                    .char_indices()
                    .skip(1)
                    .find(|&(_, c)| !(c.is_ascii_alphanumeric() || c == '_'))
                    .map_or(rest.len(), |(idx, _)| idx);
                current.push(SqlToken::Word(rest[..end].to_owned()));
                rest = &rest[end..];
            } else {
                current.push(SqlToken::Punct(ch));
                rest = &rest[ch.len_utf8()..];
            }
        }
    }

    if !current.is_empty() {
        statements.push(current);
    }
    Ok(statements)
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

fn targets_munio_schema(schema: Option<&str>) -> bool {
    matches!(schema, None | Some(MUNIO_SCHEMA))
}

fn strip_kws<'a>(tokens: &'a [SqlToken], kws: &[&str]) -> Option<&'a [SqlToken]> {
    let (head, tail) = tokens.split_at_checked(kws.len())?;
    tokens_match_kws(head, kws).then_some(tail)
}

fn parse_qualified_name(tokens: &[SqlToken]) -> Option<(Option<String>, String, &[SqlToken])> {
    if let [first, dot, second, rest @ ..] = tokens
        && dot.is_punct('.')
    {
        let schema = first.ident_lower()?;
        let obj = second.ident_lower()?;
        Some((Some(schema), obj, rest))
    } else if let [first, rest @ ..] = tokens {
        let obj = first.ident_lower()?;
        Some((None, obj, rest))
    } else {
        None
    }
}

fn extract_paren_tokens(tokens: &[SqlToken]) -> Option<(&[SqlToken], &[SqlToken])> {
    let (open, tail) = tokens.split_first()?;
    if !open.is_punct('(') {
        return None;
    }
    let mut depth = 1usize;
    for (idx, tok) in tail.iter().enumerate() {
        if tok.is_punct('(') {
            depth += 1;
        } else if tok.is_punct(')') {
            depth -= 1;
            if depth == 0 {
                return Some((&tail[..idx], &tail[idx + 1..]));
            }
        }
    }
    None
}

fn render_tokens_compact(tokens: &[SqlToken]) -> String {
    let mut out = String::new();
    let mut prev_word = false;
    for tok in tokens {
        match tok {
            SqlToken::Word(s) | SqlToken::QuotedIdent(s) => {
                if prev_word {
                    out.push(' ');
                }
                out.push_str(&s.to_ascii_lowercase());
                prev_word = true;
            }
            SqlToken::StringLit(s) => {
                out.push('\'');
                out.push_str(&s.replace('\'', "''").to_ascii_lowercase());
                out.push('\'');
                prev_word = false;
            }
            SqlToken::DollarString(s) => {
                out.push_str("$$");
                out.push_str(&s.to_ascii_lowercase());
                out.push_str("$$");
                prev_word = false;
            }
            SqlToken::Punct(c) => {
                out.push(*c);
                prev_word = false;
            }
        }
    }
    out
}

fn contains_serial_pseudo_type_tokens(tokens: &[SqlToken]) -> bool {
    tokens.iter().any(|tok| {
        matches!(
            tok,
            SqlToken::Word(w)
                if w.eq_ignore_ascii_case("serial")
                    || w.eq_ignore_ascii_case("bigserial")
                    || w.eq_ignore_ascii_case("smallserial")
        )
    })
}

fn tokens_have_security_definer(tokens: &[SqlToken]) -> bool {
    tokens
        .windows(2)
        .any(|w| w[0].is_kw("security") && w[1].is_kw("definer"))
}

fn header_pins_pg_catalog_search_path(header_tokens: &[SqlToken]) -> bool {
    for i in 0..header_tokens.len() {
        if let Some(after_set) = strip_kws(&header_tokens[i..], &["set"])
            && let [key, op, val, tail @ ..] = after_set
            && key.ident_lower().as_deref() == Some("search_path")
            && (op.is_punct('=') || op.is_kw("to"))
            && val.ident_lower().as_deref() == Some("pg_catalog")
            && !tail.first().is_some_and(|t| t.is_punct(','))
        {
            return true;
        }
    }
    false
}

fn proconfig_pins_pg_catalog_search_path(proconfig: &str) -> bool {
    proconfig.lines().any(|entry| {
        let Some((key, val)) = entry.split_once('=') else {
            return false;
        };
        key.trim().eq_ignore_ascii_case("search_path")
            && strip_ident_quotes(val.trim()).eq_ignore_ascii_case("pg_catalog")
    })
}

fn function_body_is_unsafe(body_tokens: &[SqlToken]) -> bool {
    for (i, tok) in body_tokens.iter().enumerate() {
        if tok.ident_lower().as_deref() == Some("set_config") {
            return true;
        }
        if tok.is_kw("execute") || tok.is_kw("reset") {
            return true;
        }
        if tok.is_kw("set")
            && let Some(next) = body_tokens.get(i + 1)
            && (next.is_kw("local")
                || next.is_kw("session")
                || next.ident_lower().as_deref() == Some(MUNIO_SCHEMA)
                || next.ident_lower().as_deref() == Some("search_path"))
        {
            return true;
        }
    }
    false
}

fn extract_function_body_literal(tokens: &[SqlToken]) -> Option<&str> {
    for (i, tok) in tokens.iter().enumerate() {
        if tok.is_kw("as")
            && let Some(SqlToken::DollarString(body) | SqlToken::StringLit(body)) =
                tokens.get(i + 1)
        {
            return Some(body.as_str());
        }
    }
    None
}

fn statement_touches_protected_scope(
    tokens: &[SqlToken],
    protected_set: &BTreeSet<String>,
) -> bool {
    tokens.iter().any(|tok| {
        tok.ident_lower()
            .is_some_and(|ident| ident == MUNIO_SCHEMA || protected_set.contains(&ident))
    })
}

fn tokens_match_kws(tokens: &[SqlToken], expected: &[&str]) -> bool {
    tokens.len() == expected.len()
        && tokens
            .iter()
            .zip(expected.iter())
            .all(|(tok, kw)| tok.is_kw(kw))
}

fn tokens_contain_rls_downgrade(tokens: &[SqlToken]) -> bool {
    tokens
        .windows(4)
        .any(|w| tokens_match_kws(w, &["disable", "row", "level", "security"]))
        || tokens
            .windows(5)
            .any(|w| tokens_match_kws(w, &["no", "force", "row", "level", "security"]))
}

fn tokens_have_security_invoker_enabled(relopts: &[SqlToken]) -> bool {
    relopts.windows(3).any(|w| {
        w[0].ident_lower().as_deref() == Some("security_invoker")
            && w[1].is_punct('=')
            && matches!(w[2].ident_lower().as_deref(), Some("true" | "on" | "1"))
    })
}

fn tokens_weaken_security_invoker(tokens: &[SqlToken]) -> bool {
    let resets_invoker = tokens.windows(4).any(|w| {
        w[0].is_kw("reset")
            && w[1].is_punct('(')
            && w[2].ident_lower().as_deref() == Some("security_invoker")
            && w[3].is_punct(')')
    });
    let disables_invoker = tokens.windows(3).any(|w| {
        w[0].ident_lower().as_deref() == Some("security_invoker")
            && w[1].is_punct('=')
            && matches!(w[2].ident_lower().as_deref(), Some("false" | "off" | "0"))
    });
    resets_invoker || disables_invoker
}

fn reset_protected_table_state(
    table: &str,
    rls_states: &mut BTreeMap<String, OrderedRlsState>,
    restrictive_policies: &mut BTreeMap<(String, String), BTreeSet<String>>,
    permissive_policies: &mut BTreeMap<(String, String), BTreeSet<String>>,
) {
    rls_states.insert(
        table.to_owned(),
        OrderedRlsState {
            enabled: false,
            forced: false,
            restrictive: false,
            permissive: false,
            saw_downgrade: true,
        },
    );
    restrictive_policies.retain(|(t, _), _| t != table);
    permissive_policies.retain(|(t, _), _| t != table);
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

fn normalize_predicate_compact(pred: &str) -> String {
    normalize_ws_lower(pred)
        .replace("( ", "(")
        .replace(" )", ")")
        .replace(" ,", ",")
        .replace(" =", "=")
        .replace("= ", "=")
        .replace(", ", ",")
}

fn has_fallback_predicate(pred: &str) -> bool {
    let lower = normalize_ws_lower(pred);
    lower.contains("coalesce(")
        || lower.contains("coalesce (")
        || lower.contains("is null or")
        || lower.contains("or current_setting")
}

fn tokens_have_fallback_predicate(tokens: &[SqlToken]) -> bool {
    let has_coalesce = tokens
        .iter()
        .any(|t| t.ident_lower().as_deref() == Some("coalesce"));
    let has_is_null_or = tokens
        .windows(3)
        .any(|w| w[0].is_kw("is") && w[1].is_kw("null") && w[2].is_kw("or"));
    let has_or_current_setting = tokens
        .windows(2)
        .any(|w| w[0].is_kw("or") && w[1].ident_lower().as_deref() == Some("current_setting"));
    has_coalesce || has_is_null_or || has_or_current_setting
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
/// - The DDL script must lex cleanly under PostgreSQL lexical rules (`--`, nested `/* ... */`,
///   quoted identifiers, single-quoted and `E'...'` strings, and `$tag$...$tag$` dollar quotes).
/// - Every table in `protected_tables` has both `ENABLE ROW LEVEL SECURITY` and `FORCE ROW LEVEL
///   SECURITY` without any subsequent downgrade, multi-action `ALTER TABLE`, `ALTER TABLE IF
///   EXISTS`, `DROP TABLE`, `DROP SCHEMA`, or unrecognized DDL mutation.
/// - Every table in `protected_tables` has both an `AS RESTRICTIVE` and an `AS PERMISSIVE`
///   `FOR ALL` policy for every role in `required_tenant_roles`.
/// - Zero policies target `PUBLIC`, zero policies use `COALESCE` / `IS NULL OR` fallbacks, every
///   `FOR ALL`/`FOR INSERT`/`FOR UPDATE` policy includes an explicit `WITH CHECK`, and every
///   tenant-role policy predicate matches [`RLS_RESTRICTIVE_TENANT_PREDICATE`].
/// - Every view specifies `WITH (security_invoker = true)` (or `on`/`1`) in its reloptions.
/// - Every `SECURITY DEFINER` function is listed in `admitted_security_definer_fns`, pins
///   `SET search_path = pg_catalog`, and its lexed body contains neither GUC mutation (`set_config`,
///   `SET LOCAL`, `SET SESSION`, `SET munio.*`, `RESET`) nor dynamic `EXECUTE`.
/// - Every query template in `query_templates` opens with [`GUARD_CTE_PREFIX`], unconditionally
///   consumes CTE `g`, and belongs to the closed [`QueryTemplate::ALL`] registry.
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
    let statements = match lex_sql_script(sql_script) {
        Ok(stmts) => stmts,
        Err(reason) => {
            return Err(PgStoreError::SchemaAdmissionFailed(vec![
                SchemaAdmissionViolation::MalformedSql(reason),
            ]));
        }
    };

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

    let mut created_protected_tables: BTreeSet<String> = BTreeSet::new();
    let mut rls_states: BTreeMap<String, OrderedRlsState> = BTreeMap::new();
    let mut restrictive_policies: BTreeMap<(String, String), BTreeSet<String>> = BTreeMap::new();
    let mut permissive_policies: BTreeMap<(String, String), BTreeSet<String>> = BTreeMap::new();
    let mut public_tables: BTreeSet<String> = BTreeSet::new();
    let mut missing_with_check_tables: BTreeSet<String> = BTreeSet::new();
    let mut fallback_tables: BTreeSet<String> = BTreeSet::new();
    let mut drifted_tables: BTreeSet<String> = BTreeSet::new();

    let expected_pred = normalize_predicate_compact(RLS_RESTRICTIVE_TENANT_PREDICATE);

    for tokens in &statements {
        if tokens.is_empty() {
            continue;
        }

        // CREATE SCHEMA [IF NOT EXISTS] <schema>
        if strip_kws(tokens, &["create", "schema"]).is_some() {
            continue;
        }

        // GRANT ... / REVOKE ...
        if tokens[0].is_kw("grant") || tokens[0].is_kw("revoke") {
            continue;
        }

        // CREATE [UNIQUE] INDEX ...
        if strip_kws(tokens, &["create", "index"]).is_some()
            || strip_kws(tokens, &["create", "unique", "index"]).is_some()
        {
            continue;
        }

        // CREATE TABLE [IF NOT EXISTS] <name> (...)
        if let Some(after_create_table) = strip_kws(tokens, &["create", "table"]) {
            let after_opt = strip_kws(after_create_table, &["if", "not", "exists"])
                .unwrap_or(after_create_table);
            if let Some((schema_opt, table, _)) = parse_qualified_name(after_opt)
                && targets_munio_schema(schema_opt.as_deref())
            {
                if contains_serial_pseudo_type_tokens(tokens) {
                    violations.push(SchemaAdmissionViolation::ForbiddenSerialColumn {
                        table: table.clone(),
                    });
                }
                if protected_set.contains(&table)
                    && (!created_protected_tables.insert(table.clone())
                        || rls_states.contains_key(&table))
                {
                    reset_protected_table_state(
                        &table,
                        &mut rls_states,
                        &mut restrictive_policies,
                        &mut permissive_policies,
                    );
                    violations.push(SchemaAdmissionViolation::UnrecognizedDdl(format!(
                        "re-creating protected table `{table}`"
                    )));
                }
            }
            continue;
        }

        // DROP TABLE [IF EXISTS] <name> [, ...]
        if let Some(after_drop_table) = strip_kws(tokens, &["drop", "table"]) {
            let mut rest =
                strip_kws(after_drop_table, &["if", "exists"]).unwrap_or(after_drop_table);
            let mut handled_protected = false;
            while !rest.is_empty() {
                let Some((schema_opt, table, after_name)) = parse_qualified_name(rest) else {
                    break;
                };
                if targets_munio_schema(schema_opt.as_deref()) && protected_set.contains(&table) {
                    handled_protected = true;
                    reset_protected_table_state(
                        &table,
                        &mut rls_states,
                        &mut restrictive_policies,
                        &mut permissive_policies,
                    );
                    violations.push(SchemaAdmissionViolation::UnrecognizedDdl(format!(
                        "DROP TABLE on protected table `{table}`"
                    )));
                }
                if let Some((sep, after_comma)) = after_name.split_first()
                    && sep.is_punct(',')
                {
                    rest = after_comma;
                } else {
                    break;
                }
            }
            if !handled_protected && statement_touches_protected_scope(tokens, &protected_set) {
                violations.push(SchemaAdmissionViolation::UnrecognizedDdl(
                    "DROP TABLE touching munio schema".to_owned(),
                ));
            }
            continue;
        }

        // DROP SCHEMA / ALTER SCHEMA targeting munio
        if strip_kws(tokens, &["drop", "schema"]).is_some()
            || strip_kws(tokens, &["alter", "schema"]).is_some()
        {
            if statement_touches_protected_scope(tokens, &protected_set) {
                violations.push(SchemaAdmissionViolation::UnrecognizedDdl(
                    "DROP/ALTER SCHEMA targeting munio".to_owned(),
                ));
            }
            continue;
        }

        // ALTER TABLE [IF EXISTS] [ONLY] <name> <single RLS action>
        if let Some(after_alter_table) = strip_kws(tokens, &["alter", "table"]) {
            let (has_if_exists, after_ie) = match strip_kws(after_alter_table, &["if", "exists"]) {
                Some(tail) => (true, tail),
                None => (false, after_alter_table),
            };
            let after_only = strip_kws(after_ie, &["only"]).unwrap_or(after_ie);
            if let Some((schema_opt, table, action)) = parse_qualified_name(after_only) {
                if targets_munio_schema(schema_opt.as_deref()) && protected_set.contains(&table) {
                    if has_if_exists {
                        if tokens_contain_rls_downgrade(action) {
                            let entry = rls_states.entry(table.clone()).or_default();
                            *entry = apply_ordered_rls_op(*entry, OrderedRlsOp::DisableRls);
                        }
                        violations.push(SchemaAdmissionViolation::UnrecognizedDdl(format!(
                            "ALTER TABLE IF EXISTS on protected table `{table}`"
                        )));
                    } else if tokens_match_kws(action, &["enable", "row", "level", "security"]) {
                        let entry = rls_states.entry(table).or_default();
                        *entry = apply_ordered_rls_op(*entry, OrderedRlsOp::EnableRls);
                    } else if tokens_match_kws(action, &["force", "row", "level", "security"]) {
                        let entry = rls_states.entry(table).or_default();
                        *entry = apply_ordered_rls_op(*entry, OrderedRlsOp::ForceRls);
                    } else if tokens_match_kws(action, &["disable", "row", "level", "security"]) {
                        let entry = rls_states.entry(table).or_default();
                        *entry = apply_ordered_rls_op(*entry, OrderedRlsOp::DisableRls);
                    } else if tokens_match_kws(action, &["no", "force", "row", "level", "security"])
                    {
                        let entry = rls_states.entry(table).or_default();
                        *entry = apply_ordered_rls_op(*entry, OrderedRlsOp::NoForceRls);
                    } else {
                        if tokens_contain_rls_downgrade(action) {
                            let entry = rls_states.entry(table.clone()).or_default();
                            *entry = apply_ordered_rls_op(*entry, OrderedRlsOp::DisableRls);
                        }
                        violations.push(SchemaAdmissionViolation::UnrecognizedDdl(format!(
                            "unadmitted ALTER TABLE action on protected table `{table}`"
                        )));
                    }
                } else if targets_munio_schema(schema_opt.as_deref())
                    && (has_if_exists
                        || !(tokens_match_kws(action, &["enable", "row", "level", "security"])
                            || tokens_match_kws(action, &["force", "row", "level", "security"])))
                {
                    violations.push(SchemaAdmissionViolation::UnrecognizedDdl(format!(
                        "unadmitted ALTER TABLE on `munio.{table}`"
                    )));
                }
            } else if statement_touches_protected_scope(tokens, &protected_set) {
                violations.push(SchemaAdmissionViolation::UnrecognizedDdl(
                    "malformed ALTER TABLE targeting munio".to_owned(),
                ));
            }
            continue;
        }

        // DROP POLICY [IF EXISTS] <name> ON <table>
        if let Some(after_drop_policy) = strip_kws(tokens, &["drop", "policy"]) {
            let after_ie =
                strip_kws(after_drop_policy, &["if", "exists"]).unwrap_or(after_drop_policy);
            if let Some(policy) = after_ie.first().and_then(SqlToken::ident_lower)
                && let Some(on_pos) = after_ie.iter().position(|t| t.is_kw("on"))
                && let Some((schema_opt, table, _)) = parse_qualified_name(&after_ie[on_pos + 1..])
                && targets_munio_schema(schema_opt.as_deref())
                && protected_set.contains(&table)
            {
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
            continue;
        }

        // ALTER POLICY <name> ON <table> ...
        if let Some(after_alter_policy) = strip_kws(tokens, &["alter", "policy"]) {
            if let Some(policy) = after_alter_policy.first().and_then(SqlToken::ident_lower)
                && let Some(on_pos) = after_alter_policy.iter().position(|t| t.is_kw("on"))
                && let Some((schema_opt, table, _)) =
                    parse_qualified_name(&after_alter_policy[on_pos + 1..])
                && targets_munio_schema(schema_opt.as_deref())
                && protected_set.contains(&table)
            {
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
            continue;
        }

        // CREATE POLICY <name> ON <table> ...
        if let Some(after_create_policy) = strip_kws(tokens, &["create", "policy"]) {
            let Some(policy) = after_create_policy.first().and_then(SqlToken::ident_lower) else {
                continue;
            };
            let Some(on_pos) = after_create_policy.iter().position(|t| t.is_kw("on")) else {
                continue;
            };
            let Some((schema_opt, table, clause_tokens)) =
                parse_qualified_name(&after_create_policy[on_pos + 1..])
            else {
                continue;
            };
            if !targets_munio_schema(schema_opt.as_deref()) || !protected_set.contains(&table) {
                continue;
            }

            let mut is_restrictive = false;
            let mut for_cmd: Option<String> = None;
            let mut policy_roles = Vec::new();
            let mut saw_to = false;
            let mut using_tokens: Option<&[SqlToken]> = None;
            let mut with_check_tokens: Option<&[SqlToken]> = None;

            let mut rest = clause_tokens;
            while let Some((tok, after_tok)) = rest.split_first() {
                if tok.is_kw("as") {
                    if let Some((kind, next)) = after_tok.split_first() {
                        if kind.is_kw("restrictive") {
                            is_restrictive = true;
                        }
                        rest = next;
                    } else {
                        rest = after_tok;
                    }
                } else if tok.is_kw("for") {
                    if let Some((cmd, next)) = after_tok.split_first() {
                        for_cmd = cmd.ident_lower();
                        rest = next;
                    } else {
                        rest = after_tok;
                    }
                } else if tok.is_kw("to") {
                    saw_to = true;
                    rest = after_tok;
                    while let Some((rtok, next)) = rest.split_first() {
                        if rtok.is_kw("using") || rtok.is_kw("with") {
                            break;
                        }
                        if let Some(role) = rtok.ident_lower() {
                            policy_roles.push(role);
                        }
                        rest = next;
                    }
                } else if tok.is_kw("using") {
                    if let Some((inner, next)) = extract_paren_tokens(after_tok) {
                        using_tokens = Some(inner);
                        rest = next;
                    } else {
                        rest = after_tok;
                    }
                } else if let Some(after_check) = strip_kws(rest, &["with", "check"]) {
                    if let Some((inner, next)) = extract_paren_tokens(after_check) {
                        with_check_tokens = Some(inner);
                        rest = next;
                    } else {
                        rest = after_check;
                    }
                } else {
                    rest = after_tok;
                }
            }

            if !saw_to || policy_roles.is_empty() {
                // Omitting `TO` defaults to `PUBLIC` in PostgreSQL.
                policy_roles.push("public".to_owned());
            }

            let is_select_only = for_cmd.as_deref() == Some("select");
            let is_for_all = matches!(for_cmd.as_deref(), None | Some("all"));

            let mut targets_public = false;
            let mut applies_to_tenant_role = false;
            for role in &policy_roles {
                if role == "public" {
                    targets_public = true;
                } else if tenant_role_names.contains(role.as_str()) {
                    applies_to_tenant_role = true;
                    if is_for_all {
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
            }
            if targets_public {
                public_tables.insert(table.clone());
                violations.push(SchemaAdmissionViolation::PolicyTargetsPublic {
                    table: table.clone(),
                    policy: policy.clone(),
                });
            }

            let mut fallback = false;
            if let Some(u) = using_tokens
                && tokens_have_fallback_predicate(u)
            {
                fallback = true;
            }
            if let Some(wc) = with_check_tokens
                && tokens_have_fallback_predicate(wc)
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

            if !is_select_only && with_check_tokens.is_none() {
                missing_with_check_tables.insert(table.clone());
                violations.push(SchemaAdmissionViolation::MissingWithCheck {
                    table: table.clone(),
                    policy: policy.clone(),
                });
            }

            if applies_to_tenant_role {
                let using_ok =
                    using_tokens.is_some_and(|u| render_tokens_compact(u) == expected_pred);
                let check_ok = if is_select_only {
                    false
                } else {
                    with_check_tokens.is_some_and(|wc| render_tokens_compact(wc) == expected_pred)
                };
                if !is_for_all || !using_ok || !check_ok {
                    drifted_tables.insert(table.clone());
                    violations.push(SchemaAdmissionViolation::PredicateDrift {
                        table: table.clone(),
                        policy: policy.clone(),
                    });
                }
            }
            continue;
        }

        // ALTER VIEW [IF EXISTS] <name> ...
        if let Some(after_alter_view) = strip_kws(tokens, &["alter", "view"]) {
            let after_ie =
                strip_kws(after_alter_view, &["if", "exists"]).unwrap_or(after_alter_view);
            if let Some((schema_opt, view_name, rest)) = parse_qualified_name(after_ie)
                && targets_munio_schema(schema_opt.as_deref())
            {
                if tokens_weaken_security_invoker(rest) {
                    violations.push(SchemaAdmissionViolation::ViewSecurityInvokerWeakened(
                        view_name,
                    ));
                } else if !rest
                    .windows(2)
                    .any(|w| w[0].is_kw("set") && w[1].is_punct('('))
                    || !tokens_have_security_invoker_enabled(rest)
                {
                    violations.push(SchemaAdmissionViolation::UnrecognizedDdl(format!(
                        "unadmitted ALTER VIEW on `{view_name}`"
                    )));
                }
            }
            continue;
        }

        // CREATE [OR REPLACE] [TEMP|TEMPORARY] VIEW <name> [WITH (security_invoker = true)] AS ...
        if tokens[0].is_kw("create")
            && let Some(view_pos) = tokens.iter().take(5).position(|t| t.is_kw("view"))
        {
            let after_view = &tokens[view_pos + 1..];
            let (view_name, after_name) = match parse_qualified_name(after_view) {
                Some((_, name, tail)) => (name, tail),
                None => ("<unnamed>".to_owned(), after_view),
            };
            let header_end = after_name
                .iter()
                .position(|t| t.is_kw("as"))
                .unwrap_or(after_name.len());
            let header = &after_name[..header_end];
            let mut has_invoker = false;
            for (i, tok) in header.iter().enumerate() {
                if tok.is_kw("with")
                    && let Some((relopts, _)) = extract_paren_tokens(&header[i + 1..])
                    && tokens_have_security_invoker_enabled(relopts)
                {
                    has_invoker = true;
                    break;
                }
            }
            if !has_invoker {
                violations.push(
                    SchemaAdmissionViolation::OwnerPrivilegedViewWithoutSecurityInvoker(view_name),
                );
            }
            continue;
        }

        // ALTER FUNCTION <name>(...) ...
        if let Some(after_alter_fn) = strip_kws(tokens, &["alter", "function"]) {
            if let Some((schema_opt, fn_name, _)) = parse_qualified_name(after_alter_fn)
                && targets_munio_schema(schema_opt.as_deref())
            {
                if tokens_have_security_definer(tokens) && !admitted_sd_set.contains(&fn_name) {
                    violations.push(SchemaAdmissionViolation::UnadmittedSecurityDefiner(fn_name));
                } else if admitted_sd_set.contains(&fn_name)
                    && !header_pins_pg_catalog_search_path(tokens)
                {
                    violations.push(
                        SchemaAdmissionViolation::AdmittedFunctionMissingPinnedSearchPath(fn_name),
                    );
                } else if !tokens_have_security_definer(tokens) {
                    violations.push(SchemaAdmissionViolation::UnrecognizedDdl(format!(
                        "unadmitted ALTER FUNCTION on `munio.{fn_name}`"
                    )));
                }
            }
            continue;
        }

        // CREATE [OR REPLACE] FUNCTION <name>(...) ...
        if tokens[0].is_kw("create")
            && let Some(fn_pos) = tokens.iter().take(4).position(|t| t.is_kw("function"))
        {
            if tokens_have_security_definer(tokens) {
                let fn_name = parse_qualified_name(&tokens[fn_pos + 1..])
                    .map_or_else(|| "<unnamed>".to_owned(), |(_, name, _)| name);
                if !admitted_sd_set.contains(&fn_name) {
                    violations.push(SchemaAdmissionViolation::UnadmittedSecurityDefiner(fn_name));
                } else {
                    if !header_pins_pg_catalog_search_path(tokens) {
                        violations.push(
                            SchemaAdmissionViolation::AdmittedFunctionMissingPinnedSearchPath(
                                fn_name.clone(),
                            ),
                        );
                    }
                    match extract_function_body_literal(tokens) {
                        None => {
                            violations.push(
                                SchemaAdmissionViolation::AdmittedFunctionMutatesGucOrExecutesDynamicSql(
                                    fn_name,
                                ),
                            );
                        }
                        Some(body) => match lex_sql_script(body) {
                            Err(_) => {
                                violations.push(
                                    SchemaAdmissionViolation::AdmittedFunctionMutatesGucOrExecutesDynamicSql(
                                        fn_name,
                                    ),
                                );
                            }
                            Ok(body_stmts) => {
                                let unsafe_body =
                                    body_stmts.iter().any(|st| function_body_is_unsafe(st));
                                if unsafe_body {
                                    violations.push(
                                        SchemaAdmissionViolation::AdmittedFunctionMutatesGucOrExecutesDynamicSql(
                                            fn_name,
                                        ),
                                    );
                                }
                            }
                        },
                    }
                }
            }
            continue;
        }

        // Fail closed on any unrecognized DDL/command targeting schema `munio` or a protected table.
        if statement_touches_protected_scope(tokens, &protected_set) {
            let head = tokens
                .first()
                .and_then(SqlToken::ident_lower)
                .unwrap_or_else(|| "<unknown>".to_owned());
            violations.push(SchemaAdmissionViolation::UnrecognizedDdl(format!(
                "unrecognized statement `{head}` targeting protected scope"
            )));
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
    let admitted_templates: BTreeSet<String> = QueryTemplate::ALL
        .iter()
        .map(|t| normalize_ws_lower(t.sql()))
        .collect();
    for (idx, template) in query_templates.iter().enumerate() {
        let norm_tpl = normalize_ws_lower(template);
        if !norm_tpl.starts_with(&expected_prefix) {
            violations.push(SchemaAdmissionViolation::UnguardedProtectedQueryTemplate(
                idx,
            ));
        } else if !template_consumes_guard_cte(&norm_tpl, &expected_prefix) {
            violations.push(SchemaAdmissionViolation::UnreferencedGuardCte(idx));
        } else if !admitted_templates.contains(&norm_tpl) {
            violations.push(SchemaAdmissionViolation::UnadmittedQueryTemplate(idx));
        }
    }

    if violations.is_empty() && !any_posture_failed {
        Ok(())
    } else {
        Err(PgStoreError::SchemaAdmissionFailed(violations))
    }
}

fn pg_decompiled_predicate_is_canonical(expr: &str) -> bool {
    normalize_ws_lower(expr) == normalize_ws_lower(RLS_RESTRICTIVE_TENANT_PREDICATE_PG_NORMALIZED)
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
            if cmd != "*" {
                issues.push(format!(
                    "policy `{policy}` on `munio.{table}` has polcmd `{cmd}` instead of `*`"
                ));
            } else {
                let qual_ok = pg_decompiled_predicate_is_canonical(qual);
                let check_ok = pg_decompiled_predicate_is_canonical(with_check);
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

    // 4. Check SECURITY DEFINER functions in schema munio (allowlist, pinned search_path, body).
    let admitted_sd: BTreeSet<String> = admitted_security_definer_fns
        .iter()
        .map(|f| strip_ident_quotes(f).to_ascii_lowercase())
        .collect();
    let fn_res = raw.query_simple(
        "SELECT p.proname::text, COALESCE(p.prosrc, ''), COALESCE(array_to_string(p.proconfig, E'\\n'), '') \
         FROM pg_catalog.pg_proc p \
         JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace \
         WHERE n.nspname = 'munio' AND p.prosecdef",
    )?;
    for row in &fn_res.rows {
        let fn_name = row.get_str(0)?.to_ascii_lowercase();
        let prosrc = row.get_str(1)?;
        let proconfig = row.get_str(2)?;
        if !admitted_sd.contains(&fn_name) {
            issues.push(format!(
                "unadmitted SECURITY DEFINER function `munio.{fn_name}`"
            ));
        } else {
            if !proconfig_pins_pg_catalog_search_path(proconfig) {
                issues.push(format!(
                    "admitted SECURITY DEFINER function `munio.{fn_name}` lacks pinned search_path=pg_catalog"
                ));
            }
            let unsafe_body = match lex_sql_script(prosrc) {
                Err(_) => true,
                Ok(stmts) => stmts.iter().any(|st| function_body_is_unsafe(st)),
            };
            if unsafe_body {
                issues.push(format!(
                    "admitted SECURITY DEFINER function `munio.{fn_name}` body mutates GUC or executes dynamic SQL"
                ));
            }
        }
    }

    // 5. Execute canonical TenantRlsDdl::rls_posture_check_sql() per (protected_table, role) to
    //    verify role/db GUC-default absence, schema/table privileges, partition exclusion, and
    //    exact policy set on the live catalog.
    for &table in protected_tables {
        let lower_table = table.to_ascii_lowercase();
        for &role in required_tenant_roles {
            let restrictive_name = format!("rls_r_{lower_table}_{}", role.as_str());
            let permissive_name = format!("rls_p_{lower_table}_{}", role.as_str());
            let ddl = TenantRlsDdl::new(
                MUNIO_SCHEMA,
                &lower_table,
                role.as_str(),
                &restrictive_name,
                &permissive_name,
            )?;
            let posture_res = raw.query_simple(&ddl.rls_posture_check_sql())?;
            let valid = posture_res
                .rows
                .first()
                .and_then(|r| r.get_str(0).ok())
                .is_some_and(|v| matches!(v, "t" | "true"));
            if !valid {
                issues.push(format!(
                    "canonical RLS posture check failed for `munio.{lower_table}` role `{}`",
                    role.as_str()
                ));
            }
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
        let all_templates: Vec<&str> = QueryTemplate::ALL.iter().map(|t| t.sql()).collect();
        validate_schema_admission(
            schema.full_ddl(),
            &table_names,
            RuntimeRole::TENANT_RUNTIME_ROLES,
            &[],
            &all_templates,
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

        // 7. Unadmitted SECURITY DEFINER function, admitted clean function (pinned search_path),
        //    missing search_path, & admitted functions calling set_config / SET LOCAL / SET SESSION /
        //    SET munio.* / RESET / EXECUTE across dollar-tagged, single-quoted, and E'...' bodies.
        let good_sd = format!(
            "{base}\nCREATE FUNCTION \"munio\".\"clean_fn\"() RETURNS integer LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$ BEGIN RETURN 1; END; $$;\n"
        );
        validate_schema_admission(&good_sd, &tables, &roles, &["clean_fn"], &[])?;

        let missing_search_path_sd = format!(
            "{base}\nCREATE FUNCTION \"munio\".\"clean_fn\"() RETURNS integer LANGUAGE plpgsql SECURITY DEFINER AS $$ BEGIN RETURN 1; END; $$;\n"
        );
        assert!(matches!(
            validate_schema_admission(&missing_search_path_sd, &tables, &roles, &["clean_fn"], &[]),
            Err(PgStoreError::SchemaAdmissionFailed(ref v))
                if v.contains(&SchemaAdmissionViolation::AdmittedFunctionMissingPinnedSearchPath(
                    "clean_fn".to_owned()
                ))
        ));

        let bad_sd = format!(
            "{base}\nCREATE FUNCTION \"munio\".\"evil_fn\"() RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$ BEGIN PERFORM set_config('munio.tenant_id', 'x', true); END; $$;\n"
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
        for (fn_name, body_decl) in [
            (
                "local_fn",
                "AS $$ BEGIN SET LOCAL munio.tenant_id = 'x'; END; $$",
            ),
            (
                "sess_fn",
                "AS $$ BEGIN SET SESSION work_mem = '4MB'; END; $$",
            ),
            (
                "guc_fn",
                "AS $fn$ BEGIN SET munio.tenant_id = 'x'; END; $fn$",
            ),
            ("reset_fn", "AS 'BEGIN RESET ALL; END;'"),
            (
                "esc_fn",
                "AS E'BEGIN PERFORM set_config(''munio.tenant_id'', ''x'', true); END;'",
            ),
            ("dyn_fn", "AS $$ BEGIN EXECUTE 'SELECT 1'; END; $$"),
        ] {
            let sql = format!(
                "{base}\nCREATE FUNCTION \"munio\".\"{fn_name}\"() RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog {body_decl};\n"
            );
            assert!(
                matches!(
                    validate_schema_admission(&sql, &tables, &roles, &[fn_name], &[]),
                    Err(PgStoreError::SchemaAdmissionFailed(ref v))
                        if v.contains(
                            &SchemaAdmissionViolation::AdmittedFunctionMutatesGucOrExecutesDynamicSql(
                                fn_name.to_owned()
                            )
                        )
                ),
                "expected AdmittedFunctionMutatesGucOrExecutesDynamicSql for `{fn_name}`"
            );
        }

        // 8. Unguarded, unreferenced, and unadmitted query templates (closed QueryTemplate::ALL).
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
        for bypass_tpl in [
            format!("{GUARD_CTE_PREFIX} SELECT '(SELECT g.ok FROM g)' FROM \"munio\".\"tenants\""),
            format!(
                "{GUARD_CTE_PREFIX} SELECT tenant_id FROM \"munio\".\"tenants\" -- (SELECT g.ok FROM g)"
            ),
            format!(
                "{GUARD_CTE_PREFIX} SELECT tenant_id FROM \"munio\".\"tenants\" WHERE TRUE OR (SELECT g.ok FROM g)"
            ),
            format!(
                "{GUARD_CTE_PREFIX} SELECT tenant_id FROM \"munio\".\"tenants\" WHERE FALSE AND (SELECT g.ok FROM g)"
            ),
        ] {
            assert!(
                matches!(
                    validate_schema_admission(base, &tables, &roles, &[], &[&bypass_tpl]),
                    Err(PgStoreError::SchemaAdmissionFailed(ref v))
                        if v.contains(&SchemaAdmissionViolation::UnadmittedQueryTemplate(0))
                ),
                "expected UnadmittedQueryTemplate for `{bypass_tpl}`"
            );
        }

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
            "{base}\nALTER FUNCTION \"munio\".\"munio_guc_guard\"(TEXT, TEXT, BIGINT, TEXT, TEXT) SECURITY DEFINER;\n"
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

        // 10. Structural DDL bypasses: multi-action ALTER TABLE, ALTER TABLE IF EXISTS,
        //     DROP TABLE + recreate, quoted "$$" view-alias sandwich, FOR SELECT tenant policy,
        //     and malformed SQL constructs.
        let multi_alter = format!(
            "{base}\nALTER TABLE \"munio\".\"tenants\" DISABLE ROW LEVEL SECURITY, NO FORCE ROW LEVEL SECURITY;\n"
        );
        assert!(matches!(
            validate_schema_admission(&multi_alter, &tables, &roles, &[], &[]),
            Err(PgStoreError::SchemaAdmissionFailed(ref v))
                if v.iter().any(|x| matches!(x, SchemaAdmissionViolation::UnrecognizedDdl(_)))
                    && v.contains(&SchemaAdmissionViolation::RlsDisabledOrUnforcedAfterEnable(
                        "tenants".to_owned()
                    ))
        ));
        let alter_if_exists = format!(
            "{base}\nALTER TABLE IF EXISTS \"munio\".\"tenants\" DISABLE ROW LEVEL SECURITY;\n"
        );
        assert!(matches!(
            validate_schema_admission(&alter_if_exists, &tables, &roles, &[], &[]),
            Err(PgStoreError::SchemaAdmissionFailed(ref v))
                if v.iter().any(|x| matches!(x, SchemaAdmissionViolation::UnrecognizedDdl(_)))
        ));
        let drop_and_recreate = format!(
            "{base}\nDROP TABLE \"munio\".\"tenants\";\nCREATE TABLE \"munio\".\"tenants\" (tenant_id UUID PRIMARY KEY);\n"
        );
        assert!(matches!(
            validate_schema_admission(&drop_and_recreate, &tables, &roles, &[], &[]),
            Err(PgStoreError::SchemaAdmissionFailed(ref v))
                if v.iter().any(|x| matches!(x, SchemaAdmissionViolation::UnrecognizedDdl(_)))
                    && v.contains(&SchemaAdmissionViolation::MissingEnableRls("tenants".to_owned()))
        ));
        let dollar_alias_sandwich = format!(
            "{base}\nCREATE VIEW \"munio\".\"v_tricky\" WITH (security_invoker = true) AS SELECT 1 AS \"$$\";\n\
             ALTER TABLE \"munio\".\"tenants\" DISABLE ROW LEVEL SECURITY;\n\
             CREATE VIEW \"munio\".\"v_tricky2\" WITH (security_invoker = true) AS SELECT 1 AS \"$$\";\n"
        );
        assert!(matches!(
            validate_schema_admission(&dollar_alias_sandwich, &tables, &roles, &[], &[]),
            Err(PgStoreError::SchemaAdmissionFailed(ref v))
                if v.contains(&SchemaAdmissionViolation::RlsDisabledOrUnforcedAfterEnable(
                    "tenants".to_owned()
                ))
        ));
        let for_select_only = base.replace(
            "CREATE POLICY \"rls_r_tenants_munio_app\" ON \"munio\".\"tenants\" AS RESTRICTIVE FOR ALL TO \"munio_app\"",
            "CREATE POLICY \"rls_r_tenants_munio_app\" ON \"munio\".\"tenants\" AS RESTRICTIVE FOR SELECT TO \"munio_app\"",
        );
        assert!(matches!(
            validate_schema_admission(&for_select_only, &tables, &roles, &[], &[]),
            Err(PgStoreError::SchemaAdmissionFailed(ref v))
                if v.iter().any(|x| matches!(x, SchemaAdmissionViolation::PredicateDrift { .. }))
                    && v.contains(&SchemaAdmissionViolation::MissingRestrictivePolicy {
                        table: "tenants".to_owned(),
                        role: "munio_app".to_owned(),
                    })
        ));
        for malformed in [
            "SELECT /* unterminated",
            "SELECT /* outer /* inner */ still open",
            "SELECT 'unterminated",
            "SELECT E'unterminated\\'",
            "SELECT $tag$unterminated",
            "SELECT \"unterminated",
        ] {
            assert!(
                matches!(
                    validate_schema_admission(malformed, &tables, &roles, &[], &[]),
                    Err(PgStoreError::SchemaAdmissionFailed(ref v))
                        if v.iter().any(|x| matches!(x, SchemaAdmissionViolation::MalformedSql(_)))
                ),
                "expected MalformedSql for `{malformed}`"
            );
        }
        Ok(())
    }

    #[test]
    fn sql_lexer_and_predicate_helpers_cover_all_lexical_edge_cases() -> Result<(), PgStoreError> {
        let stmts = lex_sql_script(
            "-- header; comment\nSELECT 'it''s;ok'; /* outer /* nested */ comment */ CREATE FUNCTION f() AS $fn$ BEGIN; END; $fn$; ; SELECT $1, \"$$\", E'a\\'b' -- trailing",
        )
        .map_err(PgStoreError::WireProtocol)?;
        assert_eq!(stmts.len(), 3);
        assert_eq!(stmts[0].len(), 2);
        assert!(matches!(&stmts[0][1], SqlToken::StringLit(s) if s == "it's;ok"));
        assert!(
            stmts[1]
                .iter()
                .any(|t| matches!(t, SqlToken::DollarString(s) if s.contains("BEGIN; END;")))
        );
        assert!(
            stmts[2]
                .iter()
                .any(|t| matches!(t, SqlToken::QuotedIdent(q) if q == "$$"))
        );
        assert!(
            stmts[2]
                .iter()
                .any(|t| matches!(t, SqlToken::StringLit(s) if s == "a'b"))
        );

        assert_eq!(parse_dollar_tag("$$rest"), Some("$$"));
        assert_eq!(parse_dollar_tag("$fn_1$rest"), Some("$fn_1$"));
        assert_eq!(parse_dollar_tag("$1"), None);
        assert_eq!(parse_dollar_tag("$bad-tag$"), None);

        assert!(proconfig_pins_pg_catalog_search_path(
            "search_path=pg_catalog"
        ));
        assert!(proconfig_pins_pg_catalog_search_path(
            "work_mem=4MB\nsearch_path=\"pg_catalog\""
        ));
        assert!(!proconfig_pins_pg_catalog_search_path(
            "search_path=pg_catalog, public"
        ));
        assert!(!proconfig_pins_pg_catalog_search_path(""));

        let unsafe_body = lex_sql_script("BEGIN SET munio.tenant_id = 'x'; END;")
            .map_err(PgStoreError::WireProtocol)?;
        assert!(unsafe_body.iter().any(|st| function_body_is_unsafe(st)));
        let safe_body =
            lex_sql_script("BEGIN RETURN 1; END;").map_err(PgStoreError::WireProtocol)?;
        assert!(!safe_body.iter().any(|st| function_body_is_unsafe(st)));

        let fb_tokens = lex_sql_script("COALESCE(x, y)").map_err(PgStoreError::WireProtocol)?;
        assert!(tokens_have_fallback_predicate(&fb_tokens[0]));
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

        // Exact pg_decompiled_predicate_is_canonical coverage (rejects permissive OR/operator drift).
        assert!(pg_decompiled_predicate_is_canonical(
            RLS_RESTRICTIVE_TENANT_PREDICATE_PG_NORMALIZED
        ));
        assert!(!pg_decompiled_predicate_is_canonical(
            "((tenant_id)::text = nullif(current_setting('munio.tenant_id'::text, true), ''::text))"
        ));
        assert!(!pg_decompiled_predicate_is_canonical(
            "(tenant_id >= (NULLIF(current_setting('munio.tenant_id'::text, true), ''::text))::uuid)"
        ));
        assert!(!pg_decompiled_predicate_is_canonical(
            "(tenant_id = tenant_id) OR (tenant_id = (NULLIF(current_setting('munio.tenant_id'::text, true), ''::text))::uuid)"
        ));
        assert!(!pg_decompiled_predicate_is_canonical(
            "(other_col = nullif(current_setting('munio.tenant_id', true), ''))"
        ));
        assert!(!pg_decompiled_predicate_is_canonical(
            "tenant_id IS NOT NULL"
        ));
        Ok(())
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
                        Some("3/10".to_owned()),
                    ])],
                    command_tag: "SELECT 1".to_owned(),
                }),
                Ok(crate::wire::QueryResult {
                    rows: vec![crate::wire::PgRow::new(vec![
                        Some("700".to_owned()),
                        Some("3/10".to_owned()),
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
                        Some("f".to_owned()),
                        Some("f".to_owned()),
                        Some("f".to_owned()),
                        Some("f".to_owned()),
                    ])],
                    command_tag: "SELECT 1".to_owned(),
                }),
                Ok(crate::wire::QueryResult {
                    rows: vec![crate::wire::PgRow::new(vec![Some("munio_app".to_owned())])],
                    command_tag: "SELECT 1".to_owned(),
                }),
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
                        Some("*".to_owned()),
                        Some("munio_app".to_owned()),
                        Some(canonical.to_owned()),
                        Some(canonical.to_owned()),
                    ]),
                    crate::wire::PgRow::new(vec![
                        Some("audit_events".to_owned()),
                        Some("rls_p_audit_app".to_owned()),
                        Some("true".to_owned()),
                        Some("*".to_owned()),
                        Some("munio_app".to_owned()),
                        Some(canonical.to_owned()),
                        Some(canonical.to_owned()),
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
                rows: vec![crate::wire::PgRow::new(vec![
                    Some("munio_resolve_tenant_context".to_owned()),
                    Some("BEGIN RETURN 1; END;".to_owned()),
                    Some("search_path=pg_catalog".to_owned()),
                ])],
                command_tag: "SELECT 1".to_owned(),
            }),
            Ok(crate::wire::QueryResult {
                rows: vec![crate::wire::PgRow::new(vec![Some("t".to_owned())])],
                command_tag: "SELECT 1".to_owned(),
            }),
            Ok(crate::wire::QueryResult {
                rows: vec![crate::wire::PgRow::new(vec![Some("t".to_owned())])],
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
                    crate::wire::PgRow::new(vec![
                        Some("tenants".to_owned()),
                        Some("select_only_app".to_owned()),
                        Some("f".to_owned()),
                        Some("r".to_owned()),
                        Some("munio_app".to_owned()),
                        Some(canonical.to_owned()),
                        Some(String::new()),
                    ]),
                ],
                command_tag: "SELECT 5".to_owned(),
            }),
            Ok(crate::wire::QueryResult {
                rows: vec![crate::wire::PgRow::new(vec![
                    Some("v_unsafe".to_owned()),
                    Some(String::new()),
                ])],
                command_tag: "SELECT 1".to_owned(),
            }),
            Ok(crate::wire::QueryResult {
                rows: vec![
                    crate::wire::PgRow::new(vec![
                        Some("rogue_definer".to_owned()),
                        Some("BEGIN RETURN 1; END;".to_owned()),
                        Some("search_path=pg_catalog".to_owned()),
                    ]),
                    crate::wire::PgRow::new(vec![
                        Some("munio_resolve_tenant_context".to_owned()),
                        Some(
                            "BEGIN PERFORM set_config('munio.tenant_id', 'x', true); END;"
                                .to_owned(),
                        ),
                        Some("search_path=pg_catalog, public".to_owned()),
                    ]),
                ],
                command_tag: "SELECT 2".to_owned(),
            }),
            Ok(crate::wire::QueryResult {
                rows: vec![crate::wire::PgRow::new(vec![Some("f".to_owned())])],
                command_tag: "SELECT 1".to_owned(),
            }),
            Ok(crate::wire::QueryResult {
                rows: vec![crate::wire::PgRow::new(vec![Some("f".to_owned())])],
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
            "has polcmd `r` instead of `*`",
            "drifted from canonical tenant predicate",
            "policy `drifted_check_only` on `munio.tenants` drifted from canonical tenant predicate",
            "policy `drifted_qual_only` on `munio.tenants` drifted from canonical tenant predicate",
            "missing restrictive policy",
            "missing permissive policy",
            "lacks security_invoker=true",
            "unadmitted SECURITY DEFINER function",
            "lacks pinned search_path=pg_catalog",
            "body mutates GUC or executes dynamic SQL",
            "canonical RLS posture check failed for `munio.tenants` role `munio_app`",
        ] {
            assert!(
                issues.iter().any(|i| i.contains(expected)),
                "missing expected issue `{expected}` in {issues:?}"
            );
        }
        assert!(
            issues
                .iter()
                .any(|i| i.contains("bad_pub") && i.contains("omits WITH CHECK")),
            "expected bad_pub to trigger omits WITH CHECK"
        );
        assert!(
            !issues
                .iter()
                .any(|i| i.contains("select_only_app") && i.contains("omits WITH CHECK")),
            "SELECT-only policy must not trigger omits WITH CHECK"
        );

        // Unlexable prosrc in catalog verification must fail closed (Err(_) => true).
        let mut bad_prosrc = CatalogStubConn::with_catalog_responses(vec![
            Ok(crate::wire::QueryResult::default()),
            Ok(crate::wire::QueryResult::default()),
            Ok(crate::wire::QueryResult::default()),
            Ok(crate::wire::QueryResult {
                rows: vec![crate::wire::PgRow::new(vec![
                    Some("munio_resolve_tenant_context".to_owned()),
                    Some("BEGIN SELECT 'unterminated".to_owned()),
                    Some("search_path=pg_catalog".to_owned()),
                ])],
                command_tag: "SELECT 1".to_owned(),
            }),
        ])?;
        let bad_prosrc_err = verify_installed_catalog_rls_posture(
            &mut bad_prosrc,
            &[],
            &[],
            &["munio_resolve_tenant_context"],
        );
        assert!(matches!(
            bad_prosrc_err,
            Err(PgStoreError::CatalogVerificationFailed(ref issues))
                if issues.iter().any(|i| i.contains("body mutates GUC or executes dynamic SQL"))
        ));

        // Additional lexer, helper, and DDL admission fail-closed branches.
        assert_eq!(parse_dollar_tag("$_tag1$body"), Some("$_tag1$"));
        assert_eq!(parse_dollar_tag("$1"), None);
        assert_eq!(parse_dollar_tag("$!bad$"), None);
        let lexed_params =
            lex_sql_script("SELECT $1, $12, $;").map_err(PgStoreError::WireProtocol)?;
        assert_eq!(
            lexed_params[0],
            vec![
                SqlToken::Word("SELECT".to_owned()),
                SqlToken::Word("$1".to_owned()),
                SqlToken::Punct(','),
                SqlToken::Word("$12".to_owned()),
                SqlToken::Punct(','),
                SqlToken::Punct('$'),
            ]
        );
        let lexed_edges = lex_sql_script(r#"SELECT "foo""bar", $ + 1, $$body$$;"#)
            .map_err(PgStoreError::WireProtocol)?;
        assert_eq!(lexed_edges.len(), 1);
        assert!(render_tokens_compact(&lexed_edges[0]).contains("$$body$$"));
        assert!(lex_sql_script("SELECT E'abc\\").is_err());
        assert_eq!(normalize_ws_lower("  foo   bar  "), "foo bar");
        assert!(!proconfig_pins_pg_catalog_search_path("no_equals_entry"));
        assert!(extract_paren_tokens(&lexed_edges[0]).is_none());
        let unclosed_paren = lex_sql_script("(a").map_err(PgStoreError::WireProtocol)?;
        assert!(extract_paren_tokens(&unclosed_paren[0]).is_none());
        let paren_with_tail = lex_sql_script("(a b) c").map_err(PgStoreError::WireProtocol)?;
        assert_eq!(
            extract_paren_tokens(&paren_with_tail[0])
                .map(|(inner, tail)| (inner.len(), tail.len())),
            Some((2, 1))
        );

        // Direct helper unit assertions covering every boolean/operator branch.
        let lex1 = |sql: &str| -> Result<Vec<SqlToken>, PgStoreError> {
            let mut stmts = lex_sql_script(sql).map_err(PgStoreError::WireProtocol)?;
            Ok(stmts.pop().unwrap_or_default())
        };
        assert!(header_pins_pg_catalog_search_path(&lex1(
            "SET search_path = pg_catalog"
        )?));
        assert!(header_pins_pg_catalog_search_path(&lex1(
            "SET search_path TO pg_catalog"
        )?));
        assert!(!header_pins_pg_catalog_search_path(&lex1(
            "SET work_mem = pg_catalog"
        )?));
        assert!(!header_pins_pg_catalog_search_path(&lex1(
            "SET search_path FROM pg_catalog"
        )?));
        assert!(!header_pins_pg_catalog_search_path(&lex1(
            "SET search_path = public"
        )?));
        assert!(!header_pins_pg_catalog_search_path(&lex1(
            "SET search_path = pg_catalog, public"
        )?));

        let scope_set: BTreeSet<String> = ["tenants".to_owned()].into_iter().collect();
        assert!(!statement_touches_protected_scope(
            &lex1("SELECT 1 FROM public.other")?,
            &scope_set
        ));
        assert!(statement_touches_protected_scope(
            &lex1("SELECT 1 FROM munio.other")?,
            &scope_set
        ));
        assert!(statement_touches_protected_scope(
            &lex1("SELECT 1 FROM tenants")?,
            &scope_set
        ));

        assert!(tokens_contain_rls_downgrade(&lex1(
            "DISABLE ROW LEVEL SECURITY"
        )?));
        assert!(tokens_contain_rls_downgrade(&lex1(
            "NO FORCE ROW LEVEL SECURITY"
        )?));
        assert!(!tokens_contain_rls_downgrade(&lex1(
            "ENABLE ROW LEVEL SECURITY"
        )?));

        assert!(tokens_have_security_invoker_enabled(&lex1(
            "security_invoker = true"
        )?));
        assert!(tokens_have_security_invoker_enabled(&lex1(
            "security_invoker = on"
        )?));
        assert!(tokens_have_security_invoker_enabled(&lex1(
            "security_invoker = 1"
        )?));
        assert!(!tokens_have_security_invoker_enabled(&lex1(
            "security_invoker = false"
        )?));
        assert!(!tokens_have_security_invoker_enabled(&lex1(
            "security_invoker + true"
        )?));
        assert!(!tokens_have_security_invoker_enabled(&lex1(
            "security_barrier = true"
        )?));

        assert!(tokens_weaken_security_invoker(&lex1(
            "RESET (security_invoker)"
        )?));
        assert!(!tokens_weaken_security_invoker(&lex1(
            "SET (security_invoker)"
        )?));
        assert!(!tokens_weaken_security_invoker(&lex1(
            "RESET (security_barrier)"
        )?));
        assert!(!tokens_weaken_security_invoker(&lex1(
            "RESET (security_invoker ="
        )?));
        assert!(tokens_weaken_security_invoker(&lex1(
            "security_invoker = false"
        )?));
        assert!(tokens_weaken_security_invoker(&lex1(
            "security_invoker = off"
        )?));
        assert!(tokens_weaken_security_invoker(&lex1(
            "security_invoker = 0"
        )?));
        assert!(!tokens_weaken_security_invoker(&lex1(
            "security_barrier = false"
        )?));
        assert!(!tokens_weaken_security_invoker(&lex1(
            "security_invoker = true"
        )?));

        let mut test_states = BTreeMap::new();
        let mut test_r = BTreeMap::new();
        let mut test_p = BTreeMap::new();
        test_r.insert(
            ("tenants".to_owned(), "p1".to_owned()),
            ["munio_app".to_owned()].into_iter().collect(),
        );
        test_r.insert(
            ("nodes".to_owned(), "p2".to_owned()),
            ["munio_app".to_owned()].into_iter().collect(),
        );
        test_p.insert(
            ("tenants".to_owned(), "p3".to_owned()),
            ["munio_app".to_owned()].into_iter().collect(),
        );
        test_p.insert(
            ("nodes".to_owned(), "p4".to_owned()),
            ["munio_app".to_owned()].into_iter().collect(),
        );
        reset_protected_table_state("tenants", &mut test_states, &mut test_r, &mut test_p);
        assert!(!test_r.contains_key(&("tenants".to_owned(), "p1".to_owned())));
        assert!(test_r.contains_key(&("nodes".to_owned(), "p2".to_owned())));
        assert!(!test_p.contains_key(&("tenants".to_owned(), "p3".to_owned())));
        assert!(test_p.contains_key(&("nodes".to_owned(), "p4".to_owned())));

        assert!(tokens_have_fallback_predicate(&lex1("COALESCE(a, b)")?));
        assert!(tokens_have_fallback_predicate(&lex1("x IS NULL OR y")?));
        assert!(tokens_have_fallback_predicate(&lex1(
            "x OR current_setting('a')"
        )?));
        assert!(!tokens_have_fallback_predicate(&lex1(
            "tenant_id = munio.munio_resolve_tenant_context()"
        )?));

        // Positive admission script exercising CREATE UNIQUE INDEX, DROP TABLE public.* RESTRICT,
        // ALTER TABLE public.tenants (non-munio schema), ALTER TABLE munio.aux_table ENABLE RLS,
        // CREATE OR REPLACE VIEW WITH (security_invoker = true), ALTER VIEW SET (security_invoker = true),
        // and ALTER FUNCTION on admitted SECURITY DEFINER with pinned search_path.
        let valid_extended = format!(
            "CREATE UNIQUE INDEX idx_u_tenants ON munio.tenants (tenant_id);\n\
             DROP TABLE public.scratch RESTRICT;\n\
             ALTER TABLE public.tenants ADD COLUMN scratch int;\n\
             CREATE TABLE munio.aux_table (id bigint PRIMARY KEY);\n\
             ALTER TABLE munio.aux_table ENABLE ROW LEVEL SECURITY;\n\
             CREATE OR REPLACE VIEW munio.v_ok WITH (security_invoker = true) AS SELECT 1;\n\
             ALTER VIEW munio.v_ok SET (security_invoker = true);\n\
             ALTER FUNCTION munio.munio_resolve_tenant_context() SECURITY DEFINER SET search_path = pg_catalog;\n\
             CREATE TABLE IF NOT EXISTS munio.tenants (tenant_id uuid PRIMARY KEY);\n\
             ALTER TABLE munio.tenants ENABLE ROW LEVEL SECURITY;\n\
             ALTER TABLE munio.tenants FORCE ROW LEVEL SECURITY;\n\
             CREATE POLICY p_r ON munio.tenants AS RESTRICTIVE FOR ALL TO munio_app USING ({pred}) WITH CHECK ({pred});\n\
             CREATE POLICY p_p ON munio.tenants AS PERMISSIVE FOR ALL TO munio_app USING ({pred}) WITH CHECK ({pred});\n",
            pred = RLS_RESTRICTIVE_TENANT_PREDICATE
        );
        validate_schema_admission(
            &valid_extended,
            &["tenants"],
            &[RuntimeRole::App],
            &["munio_resolve_tenant_context"],
            &[],
        )?;

        // Dedicated negative cases asserting exact violation variants and absence of false positives.
        let Err(PgStoreError::SchemaAdmissionFailed(drop_protected_v)) = validate_schema_admission(
            "DROP TABLE munio.tenants;",
            &["tenants"],
            &[RuntimeRole::App],
            &[],
            &[],
        ) else {
            return Err(PgStoreError::WireProtocol(
                "expected SchemaAdmissionFailed for DROP TABLE munio.tenants".to_owned(),
            ));
        };
        assert!(drop_protected_v.iter().any(|v| matches!(
            v,
            SchemaAdmissionViolation::UnrecognizedDdl(m) if m == "DROP TABLE on protected table `tenants`"
        )));
        assert!(!drop_protected_v.iter().any(|v| matches!(
            v,
            SchemaAdmissionViolation::UnrecognizedDdl(m) if m == "DROP TABLE touching munio schema"
        )));

        let Err(PgStoreError::SchemaAdmissionFailed(recreate_v)) = validate_schema_admission(
            "CREATE TABLE munio.tenants (id bigint);\nCREATE TABLE munio.tenants (id bigint);",
            &["tenants"],
            &[RuntimeRole::App],
            &[],
            &[],
        ) else {
            return Err(PgStoreError::WireProtocol(
                "expected SchemaAdmissionFailed for duplicate CREATE TABLE".to_owned(),
            ));
        };
        assert!(recreate_v.iter().any(|v| matches!(
            v,
            SchemaAdmissionViolation::UnrecognizedDdl(m) if m.contains("re-creating protected table `tenants`")
        )));

        let Err(PgStoreError::SchemaAdmissionFailed(rls_before_create_v)) =
            validate_schema_admission(
                "ALTER TABLE munio.tenants ENABLE ROW LEVEL SECURITY;\nCREATE TABLE munio.tenants (id bigint);",
                &["tenants"],
                &[RuntimeRole::App],
                &[],
                &[],
            )
        else {
            return Err(PgStoreError::WireProtocol(
                "expected SchemaAdmissionFailed for CREATE TABLE after ALTER TABLE".to_owned(),
            ));
        };
        assert!(rls_before_create_v.iter().any(|v| matches!(
            v,
            SchemaAdmissionViolation::UnrecognizedDdl(m) if m.contains("re-creating protected table `tenants`")
        )));

        let extra_ddl = r#"
CREATE UNIQUE munio.tenants;
CREATE TABLE IF NOT EXISTS munio.aux_table (id bigint PRIMARY KEY);
DROP TABLE IF EXISTS munio.aux_table, public.other_tbl CASCADE;
DROP TABLE IF EXISTS ();
DROP SCHEMA munio CASCADE;
ALTER SCHEMA munio RENAME TO munio_old;
ALTER TABLE IF EXISTS munio.tenants NO FORCE ROW LEVEL SECURITY;
ALTER TABLE IF EXISTS munio.aux_table ENABLE ROW LEVEL SECURITY;
ALTER TABLE munio.aux_table ADD COLUMN x int;
ALTER TABLE () munio;
DROP POLICY IF EXISTS p_drop_ie ON munio.tenants;
CREATE POLICY p_unqualified ON munio.tenants USING (tenant_id = munio.munio_resolve_tenant_context()) WITH CHECK (COALESCE(current_setting('munio.tenant_id', true), '') = '');
CREATE POLICY p_empty_to ON munio.tenants FOR ALL TO USING (tenant_id = munio.munio_resolve_tenant_context()) WITH CHECK (tenant_id = munio.munio_resolve_tenant_context());
CREATE POLICY p_bad_clauses ON munio.tenants FOR SELECT TO munio_app USING foo WITH CHECK bar;
CREATE POLICY p_other_tbl ON public.other_tbl FOR ALL TO munio_app USING (true) WITH CHECK (true);
CREATE POLICY () ON munio.tenants;
CREATE POLICY p_no_on munio.tenants;
CREATE POLICY p_no_tbl ON ();
ALTER VIEW IF EXISTS munio.v_aux RENAME TO v_aux2;
ALTER VIEW munio.v_bad2 SET (security_barrier = true);
ALTER VIEW munio.v_bad3 security_invoker = true;
ALTER VIEW munio.v_bad4 SET security_invoker = true;
ALTER VIEW munio.v_bad5 RENAME (security_invoker = true);
CREATE OR REPLACE VIEW () AS SELECT 1;
ALTER FUNCTION munio.unadmitted_fn() SECURITY DEFINER;
ALTER FUNCTION munio.munio_resolve_tenant_context() RESET search_path;
ALTER FUNCTION munio.aux_fn() COST 10;
CREATE FUNCTION munio.munio_resolve_tenant_context() RETURNS void SECURITY DEFINER SET search_path = pg_catalog LANGUAGE sql;
CREATE FUNCTION munio.munio_resolve_tenant_context() RETURNS void SECURITY DEFINER SET search_path = pg_catalog AS $$ SELECT 'unterminated $$;
CREATE FUNCTION munio.munio_resolve_tenant_context() RETURNS void SECURITY DEFINER SET search_path = pg_catalog AS $$ SET search_path = public; $$;
TRUNCATE munio.tenants;
"#;
        let Err(PgStoreError::SchemaAdmissionFailed(extra_violations)) = validate_schema_admission(
            extra_ddl,
            &["tenants"],
            &[RuntimeRole::App],
            &["munio_resolve_tenant_context"],
            &[],
        ) else {
            return Err(PgStoreError::WireProtocol(
                "expected SchemaAdmissionFailed for extra_ddl".to_owned(),
            ));
        };
        assert!(extra_violations.iter().any(|v| matches!(
            v,
            SchemaAdmissionViolation::UnrecognizedDdl(m) if m.contains("unrecognized statement `create`")
        )));
        assert!(extra_violations.iter().any(|v| matches!(
            v,
            SchemaAdmissionViolation::UnrecognizedDdl(m) if m == "DROP TABLE touching munio schema"
        )));
        assert!(extra_violations.iter().any(|v| matches!(
            v,
            SchemaAdmissionViolation::UnrecognizedDdl(m) if m == "unadmitted ALTER TABLE on `munio.aux_table`"
        )));
        assert!(extra_violations.iter().any(|v| matches!(
            v,
            SchemaAdmissionViolation::DroppedOrAlteredProtectedPolicy { table, policy }
                if table == "tenants" && policy == "p_drop_ie"
        )));
        assert!(extra_violations.iter().any(|v| matches!(
            v,
            SchemaAdmissionViolation::PolicyTargetsPublic { policy, .. } if policy == "p_unqualified"
        )));
        assert!(extra_violations.iter().any(|v| matches!(
            v,
            SchemaAdmissionViolation::PolicyTargetsPublic { policy, .. } if policy == "p_empty_to"
        )));
        assert!(extra_violations.iter().any(|v| matches!(
            v,
            SchemaAdmissionViolation::PermissiveFallbackPredicate { policy, .. } if policy == "p_unqualified"
        )));
        assert!(extra_violations.iter().any(|v| matches!(
            v,
            SchemaAdmissionViolation::UnrecognizedDdl(m) if m == "unadmitted ALTER VIEW on `v_bad2`"
        )));
        assert!(extra_violations.iter().any(|v| matches!(
            v,
            SchemaAdmissionViolation::UnrecognizedDdl(m) if m == "unadmitted ALTER VIEW on `v_bad3`"
        )));
        assert!(extra_violations.iter().any(|v| matches!(
            v,
            SchemaAdmissionViolation::UnrecognizedDdl(m) if m == "unadmitted ALTER VIEW on `v_bad4`"
        )));
        assert!(extra_violations.iter().any(|v| matches!(
            v,
            SchemaAdmissionViolation::UnrecognizedDdl(m) if m == "unadmitted ALTER VIEW on `v_bad5`"
        )));
        assert!(extra_violations.iter().any(|v| matches!(
            v,
            SchemaAdmissionViolation::OwnerPrivilegedViewWithoutSecurityInvoker(name) if name == "<unnamed>"
        )));
        assert!(extra_violations.iter().any(|v| matches!(
            v,
            SchemaAdmissionViolation::UnadmittedSecurityDefiner(name) if name == "unadmitted_fn"
        )));
        assert!(extra_violations.iter().any(|v| matches!(
            v,
            SchemaAdmissionViolation::AdmittedFunctionMissingPinnedSearchPath(name) if name == "munio_resolve_tenant_context"
        )));
        assert!(extra_violations.iter().any(|v| matches!(
            v,
            SchemaAdmissionViolation::UnrecognizedDdl(m) if m == "unadmitted ALTER FUNCTION on `munio.aux_fn`"
        )));
        assert!(
            extra_violations
                .iter()
                .filter(|v| matches!(
                    v,
                    SchemaAdmissionViolation::AdmittedFunctionMutatesGucOrExecutesDynamicSql(name)
                        if name == "munio_resolve_tenant_context"
                ))
                .count()
                >= 3
        );
        assert!(extra_violations.iter().any(|v| matches!(
            v,
            SchemaAdmissionViolation::UnrecognizedDdl(msg) if msg.contains("DROP/ALTER SCHEMA")
        )));
        assert!(extra_violations.iter().any(|v| matches!(
            v,
            SchemaAdmissionViolation::UnrecognizedDdl(msg) if msg.contains("unrecognized statement `truncate`")
        )));
        Ok(())
    }
}

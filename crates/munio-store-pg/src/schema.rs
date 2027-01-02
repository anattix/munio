//! Canonical PostgreSQL schema generation (`munio` schema, core tables, per-role RLS bundles,
//! `munio_guc_guard` function) and static schema-admission validation.
//!
//! Because Munio is in pre-`v0.1.0` development, this module emits one clean canonical schema
//! definition with zero stacked legacy migration chains. Every DDL script and every protected
//! query template must pass [`validate_schema_admission`] before deployment.

use std::collections::{BTreeMap, BTreeSet};

use munio_contracts::tenancy::{
    ContextGucStatement, RLS_RESOLVER_TENANT_DISCOVERY_PREDICATE,
    RLS_RESOLVER_TENANT_DISCOVERY_PREDICATE_PG_NORMALIZED, RLS_RESTRICTIVE_TENANT_PREDICATE,
    RLS_RESTRICTIVE_TENANT_PREDICATE_PG_NORMALIZED, ResolverLookupScope, ResolverRlsDdl,
    TenantRlsDdl, validate_table_policy_uniqueness,
};
use munio_crypto::digest::try_sha256;

use crate::error::PgStoreError;
use crate::roles::{
    CoreTable, RoleOperation, RuntimeRole, VerifiedRoleConnection, admitted_operations,
    is_role_operation_admitted,
};
use crate::tenant_tx::{InternalQueryTemplate, QueryTemplate};
use crate::wire::{ConnectionHealth, PgConnection, PgServerVersion, PgTransactionStatus};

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
    /// An admitted `SECURITY DEFINER` function omits the exact canonical
    /// `SET search_path = pg_catalog, pg_temp` clause (or resets/rebinds `search_path`).
    AdmittedFunctionMissingPinnedSearchPath(String),
    /// A `GRANT` or `REVOKE` statement grants an unadmitted privilege, targets `PUBLIC`,
    /// specifies `ALL`/`WITH GRANT OPTION`, grants role membership, or targets an unknown object
    /// or grantee.
    UnadmittedPrivilege(String),
    /// A DDL statement references a table, policy, view, function, or privilege target without
    /// explicit schema qualification.
    UnqualifiedProtectedObject(String),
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
    /// bundles for all 7 tenant runtime roles across all 8 core tables, the `munio_resolver`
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

    /// Return all generated [`TenantRlsDdl`] bundles (`8 tables x 7 tenant runtime roles = 56`).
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
        "CREATE TABLE \"munio\".\"trust_floor_heads\" (\n\
         \x20\x20tenant_id UUID PRIMARY KEY REFERENCES \"munio\".\"tenants\" (tenant_id),\n\
         \x20\x20latest_epoch BIGINT NOT NULL CHECK (latest_epoch >= 1)\n\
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
         \x20\x20event_id TEXT NOT NULL CHECK (pg_catalog.length(event_id) > 0),\n\
         \x20\x20event_kind TEXT NOT NULL CHECK (pg_catalog.length(event_kind) > 0),\n\
         \x20\x20payload_digest TEXT NOT NULL CHECK (pg_catalog.length(payload_digest) > 0),\n\
         \x20\x20status TEXT NOT NULL CHECK (status IN ('pending', 'claimed', 'delivered')),\n\
         \x20\x20expires_at_unix_secs BIGINT NOT NULL,\n\
         \x20\x20claimed_by TEXT NULL CHECK (claimed_by IS NULL OR pg_catalog.length(claimed_by) > 0),\n\
         \x20\x20lease_expires_at_unix_secs BIGINT NULL,\n\
         \x20\x20CHECK (\n\
         \x20\x20\x20\x20(status = 'pending' AND claimed_by IS NULL AND lease_expires_at_unix_secs IS NULL)\n\
         \x20\x20\x20\x20OR (status = 'claimed' AND claimed_by IS NOT NULL AND lease_expires_at_unix_secs IS NOT NULL)\n\
         \x20\x20\x20\x20OR (status = 'delivered' AND claimed_by IS NOT NULL AND lease_expires_at_unix_secs IS NULL)\n\
         \x20\x20),\n\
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
        "CREATE TABLE \"munio\".\"receipt_sequences\" (\n\
         \x20\x20tenant_id UUID PRIMARY KEY REFERENCES \"munio\".\"tenants\" (tenant_id),\n\
         \x20\x20next_seq BIGINT NOT NULL CHECK (next_seq >= 1)\n\
         );\n",
    );
    out.push_str(
        "CREATE TABLE \"munio\".\"durable_receipts\" (\n\
         \x20\x20tenant_id UUID NOT NULL REFERENCES \"munio\".\"tenants\" (tenant_id),\n\
         \x20\x20receipt_id TEXT NOT NULL,\n\
         \x20\x20floor_epoch BIGINT NOT NULL CHECK (floor_epoch >= 0),\n\
         \x20\x20payload_digest TEXT NOT NULL,\n\
         \x20\x20seq BIGINT NOT NULL CHECK (seq >= 1),\n\
         \x20\x20PRIMARY KEY (tenant_id, receipt_id),\n\
         \x20\x20UNIQUE (tenant_id, seq)\n\
         );\n",
    );
    out
}

/// Render the canonical PL/pgSQL body of `munio.munio_guc_guard` (the exact source stored in
/// `pg_catalog.pg_proc.prosrc` between the `AS $$` delimiters).
#[must_use]
pub fn render_guc_guard_body_sql() -> String {
    let mut guc_exprs = Vec::with_capacity(ContextGucStatement::ALL.len());
    for stmt in ContextGucStatement::ALL {
        let guc = stmt.guc_name();
        guc_exprs.push(format!(
            "pg_catalog.octet_length(COALESCE(pg_catalog.current_setting('{guc}', true), ''))::text \
             || ':' || COALESCE(pg_catalog.current_setting('{guc}', true), '') || ';'"
        ));
    }
    let framed_body = guc_exprs.join(" || ");
    format!(
        "DECLARE\n\
         \x20\x20actual_digest TEXT;\n\
         BEGIN\n\
         \x20\x20IF expected_digest IS NULL OR expected_digest !~ '^[0-9a-f]{{64}}$'\n\
         \x20\x20\x20\x20OR guard_salt IS NULL OR guard_salt !~ '^[0-9a-f]{{32,128}}$'\n\
         \x20\x20\x20\x20OR stmt_seq IS NULL OR stmt_seq < 1\n\
         \x20\x20\x20\x20OR arg_digest IS NULL OR arg_digest !~ '^[0-9a-f]{{64}}$'\n\
         \x20\x20\x20\x20OR tx_nonce IS NULL OR tx_nonce !~ '^[0-9a-f]{{32}}$' THEN\n\
         \x20\x20\x20\x20RAISE EXCEPTION 'munio_guc_guard invalid canonical argument'\n\
         \x20\x20\x20\x20\x20\x20USING ERRCODE = 'MU001';\n\
         \x20\x20END IF;\n\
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
         END;"
    )
}

/// Render the `SECURITY INVOKER` `munio.munio_guc_guard` function verifying all 8 canonical
/// `ContextGucStatement::ALL` GUCs against `expected_digest` using domain-separated length-framed
/// canonical encoding (`munio-guc-guard-v1:<len>:<val>;...`), emitting a structured `RAISE LOG`
/// line for journal reconciliation, and raising SQLSTATE `MU001` on mismatch.
#[must_use]
pub fn render_guc_guard_function_sql() -> String {
    let body = render_guc_guard_body_sql();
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
         SET search_path = pg_catalog, pg_temp\n\
         AS $$\n\
         {body}\n\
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
pub(crate) enum SqlToken {
    Word(String),
    QuotedIdent(String),
    StringLit(String),
    DollarString(String),
    Punct(char),
}

impl SqlToken {
    pub(crate) fn is_kw(&self, kw: &str) -> bool {
        matches!(self, Self::Word(w) if w.eq_ignore_ascii_case(kw))
    }

    pub(crate) fn ident_lower(&self) -> Option<String> {
        match self {
            Self::Word(s) | Self::QuotedIdent(s) => Some(s.to_ascii_lowercase()),
            Self::StringLit(_) | Self::DollarString(_) | Self::Punct(_) => None,
        }
    }

    pub(crate) fn is_punct(&self, p: char) -> bool {
        matches!(self, Self::Punct(c) if *c == p)
    }
}

const fn is_pg_whitespace(ch: char) -> bool {
    matches!(ch, ' ' | '\t' | '\n' | '\r' | '\x0B' | '\x0C')
}

fn is_pg_ident_start(ch: char) -> bool {
    ch.is_ascii_alphabetic() || ch == '_' || (!ch.is_ascii() && !ch.is_whitespace())
}

fn is_pg_ident_cont(ch: char) -> bool {
    ch.is_ascii_alphanumeric() || ch == '_' || ch == '$' || (!ch.is_ascii() && !ch.is_whitespace())
}

/// Detect a valid PostgreSQL dollar-quote delimiter at the start of `s`: either `$$` or
/// `$tag$` where `tag` begins with a PostgreSQL identifier-start character and continues with
/// PostgreSQL identifier-continuation characters excluding `$`. Positional parameters such as
/// `$1` are never treated as dollar-quote delimiters.
fn parse_dollar_tag(s: &str) -> Option<&str> {
    let after_open = s.strip_prefix('$')?;
    if after_open.starts_with('$') {
        return Some(&s[..2]);
    }
    let mut chars = after_open.char_indices();
    let (_, first) = chars.next()?;
    if !is_pg_ident_start(first) {
        return None;
    }
    for (idx, ch) in chars {
        if ch == '$' {
            return Some(&s[..=idx + 1]);
        }
        if !is_pg_ident_cont(ch) || ch == '$' {
            return None;
        }
    }
    None
}

fn skip_pg_ws_and_comments(mut rest: &str) -> Result<&str, String> {
    loop {
        if let Some(ch) = rest.chars().next()
            && is_pg_whitespace(ch)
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
        return Ok(rest);
    }
}

fn scan_doubled_quoted<'a>(
    mut after: &'a str,
    quote: char,
    err_label: &str,
) -> Result<(String, &'a str), String> {
    let mut out = String::new();
    let q_len = quote.len_utf8();
    loop {
        let Some((chunk, tail)) = after.split_once(quote) else {
            return Err(format!("unterminated {err_label}"));
        };
        out.push_str(chunk);
        if tail.starts_with(quote) {
            out.push(quote);
            after = &tail[q_len..];
        } else {
            return Ok((out, tail));
        }
    }
}

fn parse_optional_uescape(rest: &str) -> Result<(char, &str), String> {
    let skipped = skip_pg_ws_and_comments(rest)?;
    if skipped.len() >= 7
        && skipped
            .get(..7)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("uescape"))
        && skipped[7..]
            .chars()
            .next()
            .is_none_or(|c| !is_pg_ident_cont(c))
    {
        let after_kw = skip_pg_ws_and_comments(&skipped[7..])?;
        let Some(after_quote) = after_kw.strip_prefix('\'') else {
            return Err("UESCAPE requires a single-quoted escape character".to_owned());
        };
        let (esc_raw, tail) = scan_doubled_quoted(after_quote, '\'', "UESCAPE literal")?;
        let mut chars = esc_raw.chars();
        let (Some(esc), None) = (chars.next(), chars.next()) else {
            return Err("UESCAPE literal must contain exactly one character".to_owned());
        };
        if esc.is_ascii_hexdigit()
            || esc == '+'
            || esc == '\''
            || esc == '"'
            || is_pg_whitespace(esc)
            || esc == '\0'
        {
            return Err(format!("invalid UESCAPE character `{esc}`"));
        }
        return Ok((esc, tail));
    }
    Ok(('\\', rest))
}

fn parse_hex_digits(s: &str, count: usize) -> Result<(u32, &str), String> {
    let Some(prefix) = s.get(..count) else {
        return Err("truncated unicode escape sequence".to_owned());
    };
    if !prefix.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("invalid hex digit in unicode escape sequence".to_owned());
    }
    let val = u32::from_str_radix(prefix, 16)
        .map_err(|_| "invalid hex value in unicode escape sequence".to_owned())?;
    Ok((val, &s[count..]))
}

fn decode_pg_unicode_escapes(raw: &str, esc: char) -> Result<String, String> {
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(ch) = rest.chars().next() {
        rest = &rest[ch.len_utf8()..];
        if ch == '\0' {
            return Err("NUL character forbidden in SQL literal/identifier".to_owned());
        }
        if ch != esc {
            out.push(ch);
            continue;
        }
        let Some(next) = rest.chars().next() else {
            return Err("dangling unicode escape delimiter".to_owned());
        };
        if next == esc {
            out.push(esc);
            rest = &rest[next.len_utf8()..];
        } else if next == '+' {
            let (cp, tail) = parse_hex_digits(&rest[1..], 6)?;
            if cp == 0 || (0xD800..=0xDFFF).contains(&cp) {
                return Err("invalid unicode code point in \\+XXXXXX escape".to_owned());
            }
            let decoded = char::from_u32(cp)
                .ok_or_else(|| "out-of-range unicode code point in \\+XXXXXX escape".to_owned())?;
            out.push(decoded);
            rest = tail;
        } else {
            let (unit, tail) = parse_hex_digits(rest, 4)?;
            if unit == 0 {
                return Err("NUL code point forbidden in unicode escape".to_owned());
            }
            if (0xD800..=0xDBFF).contains(&unit) {
                let Some(after_second_esc) = tail.strip_prefix(esc) else {
                    return Err("unpaired high surrogate in unicode escape".to_owned());
                };
                let (low, tail2) = parse_hex_digits(after_second_esc, 4)?;
                if !(0xDC00..=0xDFFF).contains(&low) {
                    return Err("invalid low surrogate in unicode escape".to_owned());
                }
                let cp = 0x10000 + ((unit - 0xD800) << 10) + (low - 0xDC00);
                let decoded = char::from_u32(cp)
                    .ok_or_else(|| "invalid surrogate pair code point".to_owned())?;
                out.push(decoded);
                rest = tail2;
            } else if (0xDC00..=0xDFFF).contains(&unit) {
                return Err("unpaired low surrogate in unicode escape".to_owned());
            } else {
                let decoded = char::from_u32(unit)
                    .ok_or_else(|| "invalid unicode escape code point".to_owned())?;
                out.push(decoded);
                rest = tail;
            }
        }
    }
    Ok(out)
}

/// Lexical scanner for PostgreSQL SQL scripts handling PostgreSQL whitespace (including `\x0B`
/// and `\x0C`), `--` line comments, nested `/* ... */` block comments, double-quoted identifiers
/// (`"..."` with `""` escapes), Unicode-escaped identifiers and strings (`U&"..."` / `U&'...'`
/// with optional `UESCAPE 'c'`), single-quoted and `E'...'` escape string literals, PostgreSQL
/// identifier `$` continuation (`foo$$bar$$` is one identifier, while `123$$bar$$` splits numeric
/// and dollar-quoted tokens), and token-boundary `$tag$...$tag$` dollar-quoted blocks.
///
/// Fails closed on any unterminated or malformed lexical construct.
pub(crate) fn lex_sql_script(script: &str) -> Result<Vec<Vec<SqlToken>>, String> {
    let mut statements = Vec::new();
    let mut current = Vec::new();
    let mut rest = script;

    while !rest.is_empty() {
        if let Some(ch) = rest.chars().next()
            && is_pg_whitespace(ch)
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
        if let Some(after) = rest
            .strip_prefix("U&\"")
            .or_else(|| rest.strip_prefix("u&\""))
        {
            let (raw, tail) = scan_doubled_quoted(after, '"', "unicode quoted identifier")?;
            let (esc, tail) = parse_optional_uescape(tail)?;
            let decoded = decode_pg_unicode_escapes(&raw, esc)?;
            current.push(SqlToken::QuotedIdent(decoded));
            rest = tail;
            continue;
        }
        if let Some(after) = rest
            .strip_prefix("U&'")
            .or_else(|| rest.strip_prefix("u&'"))
        {
            let (raw, tail) = scan_doubled_quoted(after, '\'', "unicode string literal")?;
            let (esc, tail) = parse_optional_uescape(tail)?;
            let decoded = decode_pg_unicode_escapes(&raw, esc)?;
            current.push(SqlToken::StringLit(decoded));
            rest = tail;
            continue;
        }
        if let Some(after) = rest.strip_prefix('"') {
            let (ident, tail) = scan_doubled_quoted(after, '"', "quoted identifier")?;
            if ident.contains('\0') {
                return Err("NUL character forbidden in quoted identifier".to_owned());
            }
            current.push(SqlToken::QuotedIdent(ident));
            rest = tail;
            continue;
        }
        if let Some(mut after) = rest.strip_prefix("E'").or_else(|| rest.strip_prefix("e'")) {
            let mut body = String::new();
            loop {
                let Some(ch) = after.chars().next() else {
                    return Err("unterminated escape string literal".to_owned());
                };
                let tail = &after[ch.len_utf8()..];
                if ch == '\\' {
                    let Some(escaped) = tail.chars().next() else {
                        return Err("unterminated escape string literal".to_owned());
                    };
                    body.push(escaped);
                    after = &tail[escaped.len_utf8()..];
                } else if ch == '\'' {
                    if let Some(doubled_tail) = tail.strip_prefix('\'') {
                        body.push('\'');
                        after = doubled_tail;
                    } else {
                        rest = tail;
                        break;
                    }
                } else {
                    body.push(ch);
                    after = tail;
                }
            }
            current.push(SqlToken::StringLit(body));
            continue;
        }
        if let Some(after) = rest.strip_prefix('\'') {
            let (body, tail) = scan_doubled_quoted(after, '\'', "string literal")?;
            current.push(SqlToken::StringLit(body));
            rest = tail;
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
            } else if ch.is_ascii_digit() {
                // Numeric literals stop before `$` so `123$$bar$$` yields `123` + `$$bar$$`.
                let end = rest
                    .char_indices()
                    .skip(1)
                    .find(|&(_, c)| !(c.is_ascii_alphanumeric() || c == '_'))
                    .map_or(rest.len(), |(idx, _)| idx);
                current.push(SqlToken::Word(rest[..end].to_owned()));
                rest = &rest[end..];
            } else if is_pg_ident_start(ch) {
                // Unquoted identifiers consume `$` so `foo$$bar$$` is one identifier, not a dollar quote.
                let end = rest
                    .char_indices()
                    .skip(1)
                    .find(|&(_, c)| !is_pg_ident_cont(c))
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
        if is_pg_whitespace(ch) {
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

fn split_top_level_commas(tokens: &[SqlToken]) -> Vec<&[SqlToken]> {
    if tokens.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut depth = 0usize;
    let mut start = 0usize;
    for (idx, tok) in tokens.iter().enumerate() {
        if tok.is_punct('(') || tok.is_punct('[') {
            depth += 1;
        } else if tok.is_punct(')') || tok.is_punct(']') {
            depth = depth.saturating_sub(1);
        } else if tok.is_punct(',') && depth == 0 {
            out.push(&tokens[start..idx]);
            start = idx + 1;
        }
    }
    out.push(&tokens[start..]);
    out
}

fn parse_pg_type_tokens(tokens: &[SqlToken]) -> Option<String> {
    if tokens.is_empty() {
        return None;
    }
    let (base, mut rest) = if let [s, dot, t, tail @ ..] = tokens
        && dot.is_punct('.')
    {
        let schema = s.ident_lower()?;
        let ty = t.ident_lower()?;
        if schema == "pg_catalog" {
            canonicalize_single_pg_type(&ty, tail)?
        } else {
            (format!("{schema}.{ty}"), tail)
        }
    } else if let Some(tail) = strip_kws(tokens, &["double", "precision"]) {
        ("double precision".to_owned(), tail)
    } else if let Some(tail) = strip_kws(tokens, &["character", "varying"]) {
        ("character varying".to_owned(), tail)
    } else if let Some(tail) = strip_kws(tokens, &["bit", "varying"]) {
        ("bit varying".to_owned(), tail)
    } else if let Some(tail) = strip_kws(tokens, &["timestamp", "with", "time", "zone"]) {
        ("timestamp with time zone".to_owned(), tail)
    } else if let Some(tail) = strip_kws(tokens, &["timestamp", "without", "time", "zone"]) {
        ("timestamp without time zone".to_owned(), tail)
    } else if let Some(tail) = strip_kws(tokens, &["time", "with", "time", "zone"]) {
        ("time with time zone".to_owned(), tail)
    } else if let Some(tail) = strip_kws(tokens, &["time", "without", "time", "zone"]) {
        ("time without time zone".to_owned(), tail)
    } else {
        let (first, tail) = tokens.split_first()?;
        let ty = first.ident_lower()?;
        canonicalize_single_pg_type(&ty, tail)?
    };

    // Optional type modifier `(...)` (dropped by PostgreSQL `oidvectortypes`).
    if let Some((_, after_mod)) = extract_paren_tokens(rest) {
        rest = after_mod;
    }

    // Re-check `with|without time zone` after `timestamp(6)` / `time(6)`.
    let mut base = base;
    if base == "timestamp without time zone" {
        if let Some(tail) = strip_kws(rest, &["with", "time", "zone"]) {
            base = "timestamp with time zone".to_owned();
            rest = tail;
        } else if let Some(tail) = strip_kws(rest, &["without", "time", "zone"]) {
            rest = tail;
        }
    } else if base == "time without time zone" {
        if let Some(tail) = strip_kws(rest, &["with", "time", "zone"]) {
            base = "time with time zone".to_owned();
            rest = tail;
        } else if let Some(tail) = strip_kws(rest, &["without", "time", "zone"]) {
            rest = tail;
        }
    }

    // Optional array suffix (`[]`, `[N]`, `ARRAY`).
    let mut is_array = false;
    while !rest.is_empty() {
        if rest[0].is_kw("array") {
            is_array = true;
            rest = &rest[1..];
        } else if rest[0].is_punct('[') {
            let close = rest.iter().position(|t| t.is_punct(']'))?;
            is_array = true;
            rest = rest[close..].split_first()?.1;
        } else {
            return None;
        }
    }
    if is_array {
        base.push_str("[]");
    }
    Some(base)
}

fn canonicalize_single_pg_type<'a>(
    ty: &str,
    tail: &'a [SqlToken],
) -> Option<(String, &'a [SqlToken])> {
    let canonical = match ty {
        "int" | "int4" | "integer" => "integer",
        "int2" | "smallint" => "smallint",
        "int8" | "bigint" => "bigint",
        "bool" | "boolean" => "boolean",
        "float4" | "real" => "real",
        "float8" => "double precision",
        "varchar" => "character varying",
        "char" | "bpchar" | "character" => "character",
        "varbit" => "bit varying",
        "decimal" | "numeric" => "numeric",
        "timestamptz" => "timestamp with time zone",
        "timetz" => "time with time zone",
        "timestamp" => "timestamp without time zone",
        "time" => "time without time zone",
        other => return Some((other.to_owned(), tail)),
    };
    Some((canonical.to_owned(), tail))
}

fn canonicalize_fn_signature_from_tokens(
    schema: &str,
    name: &str,
    arg_tokens: &[SqlToken],
) -> Result<String, String> {
    let mut canonical_args = Vec::new();
    for raw_param in split_top_level_commas(arg_tokens) {
        if raw_param.is_empty() {
            return Err(format!("empty parameter slot in `{schema}.{name}`"));
        }
        // Strip DEFAULT ... or = ...
        let mut depth = 0usize;
        let mut end = raw_param.len();
        for (idx, tok) in raw_param.iter().enumerate() {
            if tok.is_punct('(') {
                depth += 1;
            } else if tok.is_punct(')') {
                depth = depth.saturating_sub(1);
            } else if depth == 0 && (tok.is_kw("default") || tok.is_punct('=')) {
                end = idx;
                break;
            }
        }
        let mut param = &raw_param[..end];
        if param.is_empty() {
            return Err(format!("missing parameter type in `{schema}.{name}`"));
        }
        // Parameter mode (`OUT` is excluded from PostgreSQL `proargtypes` identity).
        if param[0].is_kw("out") {
            continue;
        }
        if param[0].is_kw("in") || param[0].is_kw("inout") || param[0].is_kw("variadic") {
            param = &param[1..];
        }
        if param.is_empty() {
            return Err(format!(
                "missing parameter type after mode in `{schema}.{name}`"
            ));
        }
        let ty = if let Some(direct) = parse_pg_type_tokens(param) {
            direct
        } else if param.len() >= 2 && param[0].ident_lower().is_some() {
            parse_pg_type_tokens(&param[1..])
                .ok_or_else(|| format!("unparseable parameter type in `{schema}.{name}`"))?
        } else {
            return Err(format!("unparseable parameter type in `{schema}.{name}`"));
        };
        canonical_args.push(ty);
    }
    Ok(format!("{schema}.{name}({})", canonical_args.join(", ")))
}

fn canonicalize_admitted_fn_signature(raw: &str) -> Result<String, String> {
    let stmts = lex_sql_script(raw)?;
    if stmts.len() != 1 {
        return Err(format!(
            "admitted function signature `{raw}` must be a single signature"
        ));
    }
    let tokens = &stmts[0];
    let Some((Some(schema), name, rest)) = parse_qualified_name(tokens) else {
        return Err(format!(
            "admitted function signature `{raw}` must be schema-qualified (`schema.name(args)`)"
        ));
    };
    let Some((arg_tokens, tail)) = extract_paren_tokens(rest) else {
        return Err(format!(
            "admitted function signature `{raw}` must include explicit argument type list `(...)`"
        ));
    };
    if !tail.is_empty() {
        return Err(format!(
            "admitted function signature `{raw}` has unexpected trailing tokens"
        ));
    }
    canonicalize_fn_signature_from_tokens(&schema, &name, arg_tokens)
}

fn canonicalize_oidvectortypes_signature(
    schema: &str,
    name: &str,
    oidvectortypes: &str,
) -> Result<String, String> {
    let trimmed = oidvectortypes.trim();
    if trimmed.is_empty() {
        return Ok(format!(
            "{}.{}()",
            schema.to_ascii_lowercase(),
            name.to_ascii_lowercase()
        ));
    }
    let stmts = lex_sql_script(trimmed)?;
    if stmts.len() != 1 {
        return Err(format!(
            "malformed oidvectortypes `{oidvectortypes}` for `{schema}.{name}`"
        ));
    }
    canonicalize_fn_signature_from_tokens(
        &schema.to_ascii_lowercase(),
        &name.to_ascii_lowercase(),
        &stmts[0],
    )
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

/// Verify that `header_tokens` (all function header/alter tokens before any `AS` body) contains
/// **exactly one** `SET search_path` clause pinned strictly to `pg_catalog, pg_temp`, and zero
/// `RESET search_path`, `RESET ALL`, or `SET search_path FROM CURRENT` clauses.
fn header_pins_pg_catalog_pg_temp_search_path(header_tokens: &[SqlToken]) -> bool {
    let mut valid_count = 0usize;
    let mut rest = header_tokens;
    while let Some((head, after_head)) = rest.split_first() {
        if head.is_kw("reset")
            && let Some(next) = after_head.first()
            && (next.is_kw("all") || next.ident_lower().as_deref() == Some("search_path"))
        {
            return false;
        }
        if head.is_kw("set")
            && let Some((key, after_key)) = after_head.split_first()
            && key.ident_lower().as_deref() == Some("search_path")
        {
            if let [op, first, comma, second, tail @ ..] = after_key
                && (op.is_punct('=') || op.is_kw("to"))
                && first.ident_lower().as_deref() == Some("pg_catalog")
                && comma.is_punct(',')
                && second.ident_lower().as_deref() == Some("pg_temp")
                && !tail.first().is_some_and(|t| t.is_punct(','))
            {
                valid_count += 1;
                rest = tail;
                continue;
            }
            return false;
        }
        rest = after_head;
    }
    valid_count == 1
}

/// Verify that a newline-delimited `pg_proc.proconfig` string contains **exactly one**
/// `search_path` entry pinned strictly to `pg_catalog, pg_temp`.
fn proconfig_pins_pg_catalog_pg_temp_search_path(proconfig: &str) -> bool {
    let mut seen_valid = 0usize;
    for entry in proconfig.lines() {
        let Some((key, val)) = entry.split_once('=') else {
            continue;
        };
        if !key.trim().eq_ignore_ascii_case("search_path") {
            continue;
        }
        let items: Vec<&str> = val
            .split(',')
            .map(|part| {
                let t = part.trim();
                t.strip_prefix('"')
                    .and_then(|s| s.strip_suffix('"'))
                    .unwrap_or(t)
            })
            .collect();
        if items.len() == 2
            && items[0].eq_ignore_ascii_case("pg_catalog")
            && items[1].eq_ignore_ascii_case("pg_temp")
        {
            seen_valid += 1;
        } else {
            return false;
        }
    }
    seen_valid == 1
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

fn parse_grantee_list(
    tokens: &[SqlToken],
    allow_public: bool,
) -> Result<Vec<Option<RuntimeRole>>, String> {
    if tokens.is_empty() {
        return Err("missing grantee list".to_owned());
    }
    let mut grantees = Vec::new();
    let mut expect_ident = true;
    for tok in tokens {
        if expect_ident {
            let Some(ident) = tok.ident_lower() else {
                return Err("malformed grantee identifier".to_owned());
            };
            if ident == "public" {
                if !allow_public {
                    return Err("GRANT to PUBLIC is forbidden".to_owned());
                }
                grantees.push(None);
            } else {
                let Some(role) = RuntimeRole::parse(&ident) else {
                    return Err(format!("unadmitted grantee role `{ident}`"));
                };
                grantees.push(Some(role));
            }
            expect_ident = false;
        } else if tok.is_punct(',') {
            expect_ident = true;
        } else {
            return Err("unexpected trailing clause in grantee list".to_owned());
        }
    }
    if expect_ident {
        return Err("trailing comma in grantee list".to_owned());
    }
    Ok(grantees)
}

fn parse_table_grant_ops(tokens: &[SqlToken]) -> Result<Vec<RoleOperation>, String> {
    if tokens.is_empty() {
        return Err("missing privilege list in GRANT ON TABLE".to_owned());
    }
    let mut ops = Vec::new();
    let mut expect_op = true;
    for tok in tokens {
        if expect_op {
            let Some(ident) = tok.ident_lower() else {
                return Err("malformed privilege token in GRANT ON TABLE".to_owned());
            };
            let op = match ident.as_str() {
                "select" => RoleOperation::Select,
                "insert" => RoleOperation::Insert,
                "update" => RoleOperation::Update,
                "delete" => RoleOperation::Delete,
                other => {
                    return Err(format!("unadmitted table privilege `{other}`"));
                }
            };
            ops.push(op);
            expect_op = false;
        } else if tok.is_punct(',') {
            expect_op = true;
        } else {
            return Err("unexpected token (e.g. column list) in GRANT ON TABLE".to_owned());
        }
    }
    if expect_op {
        return Err("trailing comma in GRANT ON TABLE privilege list".to_owned());
    }
    Ok(ops)
}

fn validate_grant_statement(
    tokens: &[SqlToken],
    admitted_sd_set: &BTreeSet<String>,
    violations: &mut Vec<SchemaAdmissionViolation>,
) {
    let body = &tokens[1..];
    if body.iter().any(|t| t.is_kw("with")) {
        violations.push(SchemaAdmissionViolation::UnadmittedPrivilege(
            "GRANT WITH GRANT/ADMIN/INHERIT OPTION is forbidden".to_owned(),
        ));
        return;
    }
    let Some(on_pos) = body.iter().position(|t| t.is_kw("on")) else {
        violations.push(SchemaAdmissionViolation::UnadmittedPrivilege(
            "role-membership GRANT without ON target is forbidden".to_owned(),
        ));
        return;
    };
    let priv_tokens = &body[..on_pos];
    let after_on = &body[on_pos + 1..];
    let Some(to_pos) = after_on.iter().position(|t| t.is_kw("to")) else {
        violations.push(SchemaAdmissionViolation::UnadmittedPrivilege(
            "malformed GRANT statement missing TO clause".to_owned(),
        ));
        return;
    };
    let target_tokens = &after_on[..to_pos];
    let grantee_tokens = &after_on[to_pos + 1..];

    if target_tokens.first().is_some_and(|t| t.is_kw("all")) {
        violations.push(SchemaAdmissionViolation::UnadmittedPrivilege(
            "GRANT ON ALL ... IN SCHEMA is forbidden".to_owned(),
        ));
        return;
    }

    let grantees = match parse_grantee_list(grantee_tokens, false) {
        Ok(g) => g,
        Err(reason) => {
            violations.push(SchemaAdmissionViolation::UnadmittedPrivilege(reason));
            return;
        }
    };

    if let Some(after_schema) = strip_kws(target_tokens, &["schema"]) {
        if !tokens_match_kws(priv_tokens, &["usage"]) {
            violations.push(SchemaAdmissionViolation::UnadmittedPrivilege(
                "only GRANT USAGE ON SCHEMA \"munio\" is admitted".to_owned(),
            ));
            return;
        }
        if after_schema.len() != 1 || after_schema[0].ident_lower().as_deref() != Some(MUNIO_SCHEMA)
        {
            violations.push(SchemaAdmissionViolation::UnadmittedPrivilege(
                "GRANT USAGE ON SCHEMA may only target schema `munio`".to_owned(),
            ));
        }
        return;
    }

    if let Some(after_fn) = strip_kws(target_tokens, &["function"]) {
        if !tokens_match_kws(priv_tokens, &["execute"]) {
            violations.push(SchemaAdmissionViolation::UnadmittedPrivilege(
                "only GRANT EXECUTE ON FUNCTION is admitted".to_owned(),
            ));
            return;
        }
        let Some((schema_opt, fn_name, rest)) = parse_qualified_name(after_fn) else {
            violations.push(SchemaAdmissionViolation::UnadmittedPrivilege(
                "malformed GRANT EXECUTE ON FUNCTION target".to_owned(),
            ));
            return;
        };
        let Some(schema) = schema_opt else {
            violations.push(SchemaAdmissionViolation::UnqualifiedProtectedObject(
                format!("GRANT EXECUTE ON FUNCTION `{fn_name}`"),
            ));
            return;
        };
        let Some((arg_tokens, tail)) = extract_paren_tokens(rest) else {
            violations.push(SchemaAdmissionViolation::UnadmittedPrivilege(format!(
                "GRANT EXECUTE ON FUNCTION `{schema}.{fn_name}` requires explicit signature"
            )));
            return;
        };
        if !tail.is_empty() {
            violations.push(SchemaAdmissionViolation::UnadmittedPrivilege(format!(
                "GRANT EXECUTE ON FUNCTION `{schema}.{fn_name}` has trailing tokens"
            )));
            return;
        }
        let sig = match canonicalize_fn_signature_from_tokens(&schema, &fn_name, arg_tokens) {
            Ok(s) => s,
            Err(err) => {
                violations.push(SchemaAdmissionViolation::UnadmittedPrivilege(err));
                return;
            }
        };
        let guard_sig = "munio.munio_guc_guard(text, text, bigint, text, text)";
        if sig != guard_sig && !admitted_sd_set.contains(&sig) {
            violations.push(SchemaAdmissionViolation::UnadmittedPrivilege(format!(
                "GRANT EXECUTE on unadmitted function `{sig}`"
            )));
        }
        return;
    }

    // Table grant: `GRANT <ops> ON [TABLE] "munio"."<table>" TO <roles>`
    let table_tokens = strip_kws(target_tokens, &["table"]).unwrap_or(target_tokens);
    let Some((schema_opt, table, tail)) = parse_qualified_name(table_tokens) else {
        violations.push(SchemaAdmissionViolation::UnadmittedPrivilege(
            "malformed GRANT ON TABLE target".to_owned(),
        ));
        return;
    };
    if !tail.is_empty() {
        violations.push(SchemaAdmissionViolation::UnadmittedPrivilege(
            "GRANT ON TABLE must target a single table".to_owned(),
        ));
        return;
    }
    let Some(schema) = schema_opt else {
        violations.push(SchemaAdmissionViolation::UnqualifiedProtectedObject(
            format!("GRANT ON TABLE `{table}`"),
        ));
        return;
    };
    if schema != MUNIO_SCHEMA {
        violations.push(SchemaAdmissionViolation::UnadmittedPrivilege(format!(
            "GRANT ON TABLE `{schema}.{table}` outside schema `munio` is forbidden"
        )));
        return;
    }
    let Some(core_table) = CoreTable::parse(&table) else {
        violations.push(SchemaAdmissionViolation::UnadmittedPrivilege(format!(
            "GRANT ON unknown table `munio.{table}` is forbidden"
        )));
        return;
    };
    let ops = match parse_table_grant_ops(priv_tokens) {
        Ok(o) => o,
        Err(reason) => {
            violations.push(SchemaAdmissionViolation::UnadmittedPrivilege(reason));
            return;
        }
    };
    for grantee in grantees.into_iter().flatten() {
        for &op in &ops {
            if !is_role_operation_admitted(grantee, core_table, op) {
                violations.push(SchemaAdmissionViolation::UnadmittedPrivilege(format!(
                    "role `{}` is not admitted `{}` on `munio.{}`",
                    grantee.as_str(),
                    op.as_sql(),
                    core_table.as_str()
                )));
            }
        }
    }
}

fn validate_revoke_statement(tokens: &[SqlToken], violations: &mut Vec<SchemaAdmissionViolation>) {
    let body = &tokens[1..];
    let Some(on_pos) = body.iter().position(|t| t.is_kw("on")) else {
        violations.push(SchemaAdmissionViolation::UnadmittedPrivilege(
            "malformed REVOKE statement missing ON clause".to_owned(),
        ));
        return;
    };
    let priv_tokens = &body[..on_pos];
    let is_all = tokens_match_kws(priv_tokens, &["all"])
        || tokens_match_kws(priv_tokens, &["all", "privileges"]);
    if !is_all {
        violations.push(SchemaAdmissionViolation::UnadmittedPrivilege(
            "only REVOKE ALL [PRIVILEGES] is admitted".to_owned(),
        ));
        return;
    }
    let after_on = &body[on_pos + 1..];
    let Some(from_pos) = after_on.iter().position(|t| t.is_kw("from")) else {
        violations.push(SchemaAdmissionViolation::UnadmittedPrivilege(
            "malformed REVOKE statement missing FROM clause".to_owned(),
        ));
        return;
    };
    let target_tokens = &after_on[..from_pos];
    let mut from_tokens = &after_on[from_pos + 1..];
    if let Some((last, init)) = from_tokens.split_last()
        && (last.is_kw("restrict") || last.is_kw("cascade"))
    {
        from_tokens = init;
    }
    if let Err(reason) = parse_grantee_list(from_tokens, true) {
        violations.push(SchemaAdmissionViolation::UnadmittedPrivilege(reason));
        return;
    }
    if let Some(after_schema) = strip_kws(target_tokens, &["schema"]) {
        if after_schema.len() != 1 || after_schema[0].ident_lower().as_deref() != Some(MUNIO_SCHEMA)
        {
            violations.push(SchemaAdmissionViolation::UnadmittedPrivilege(
                "REVOKE ON SCHEMA may only target schema `munio`".to_owned(),
            ));
        }
        return;
    }
    if let Some(after_fn) = strip_kws(target_tokens, &["function"]) {
        let Some((schema_opt, fn_name, rest)) = parse_qualified_name(after_fn) else {
            violations.push(SchemaAdmissionViolation::UnadmittedPrivilege(
                "malformed REVOKE ON FUNCTION target".to_owned(),
            ));
            return;
        };
        let Some(schema) = schema_opt else {
            violations.push(SchemaAdmissionViolation::UnqualifiedProtectedObject(
                format!("REVOKE ON FUNCTION `{fn_name}`"),
            ));
            return;
        };
        let Some((_, tail)) = extract_paren_tokens(rest) else {
            violations.push(SchemaAdmissionViolation::UnadmittedPrivilege(format!(
                "REVOKE ON FUNCTION `{schema}.{fn_name}` requires explicit signature"
            )));
            return;
        };
        if schema != MUNIO_SCHEMA || !tail.is_empty() {
            violations.push(SchemaAdmissionViolation::UnadmittedPrivilege(format!(
                "REVOKE ON FUNCTION `{schema}.{fn_name}` outside `munio` or malformed"
            )));
        }
        return;
    }
    let table_tokens = strip_kws(target_tokens, &["table"]).unwrap_or(target_tokens);
    let Some((schema_opt, table, tail)) = parse_qualified_name(table_tokens) else {
        violations.push(SchemaAdmissionViolation::UnadmittedPrivilege(
            "malformed REVOKE ON TABLE target".to_owned(),
        ));
        return;
    };
    let Some(schema) = schema_opt else {
        violations.push(SchemaAdmissionViolation::UnqualifiedProtectedObject(
            format!("REVOKE ON TABLE `{table}`"),
        ));
        return;
    };
    if schema != MUNIO_SCHEMA || !tail.is_empty() || CoreTable::parse(&table).is_none() {
        violations.push(SchemaAdmissionViolation::UnadmittedPrivilege(format!(
            "REVOKE ON TABLE `{schema}.{table}` is not an admitted core table"
        )));
    }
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
/// fail-closed positive DDL allowlist and schema admission rules:
/// - The DDL script must lex cleanly under PostgreSQL lexical rules (`--`, nested `/* ... */`,
///   quoted identifiers, `U&"..."` / `U&'...'` + `UESCAPE`, single-quoted and `E'...'` strings,
///   PostgreSQL `$` identifier continuation, and token-boundary `$tag$...$tag$` dollar quotes).
/// - Strict positive DDL allowlist: only explicitly admitted `CREATE SCHEMA "munio"`,
///   `CREATE TABLE "munio".*`, `CREATE [UNIQUE] INDEX ... ON "munio".*`, single-action
///   `ALTER TABLE [ONLY] "munio".* ENABLE|FORCE ROW LEVEL SECURITY`, `CREATE POLICY ... ON
///   "munio".*`, `CREATE [OR REPLACE] VIEW "munio".* WITH (security_invoker = true|on|1)`,
///   `ALTER VIEW "munio".* SET (security_invoker = true|on|1)`, admitted `CREATE [OR REPLACE]
///   FUNCTION`, admitted `ALTER FUNCTION`, and matrix-enforced `GRANT`/`REVOKE` statements are
///   accepted. Every other statement (including `DROP`, `SET`, `DO`, `ALTER ROLE`, `CREATE
///   TRIGGER`, `CREATE RULE`, `CREATE EXTENSION`, `ALTER DEFAULT PRIVILEGES`, `TRUNCATE`, DML,
///   etc.) is rejected unconditionally.
/// - Every table, policy, view, function, and privilege target MUST be explicitly
///   schema-qualified (`"munio".*`); unqualified references fail closed.
/// - Every `GRANT`/`REVOKE` is enforced against [`is_role_operation_admitted`] (rejecting
///   `PUBLIC`, `ALL`, `WITH GRANT OPTION`, role membership grants, `ON ALL TABLES`, and unknown
///   targets/grantees).
/// - Every `SECURITY DEFINER` function is matched by canonical qualified signature
///   `schema.name(type1, type2)` against `admitted_security_definer_fns`, pins exact
///   `SET search_path = pg_catalog, pg_temp` (no `RESET`/`FROM CURRENT`/duplicate clauses), and
///   its lexed body contains neither GUC mutation nor dynamic `EXECUTE`.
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
    let mut admitted_sd_set: BTreeSet<String> = BTreeSet::new();
    for &raw_sig in admitted_security_definer_fns {
        match canonicalize_admitted_fn_signature(raw_sig) {
            Ok(sig) => {
                admitted_sd_set.insert(sig);
            }
            Err(reason) => {
                violations.push(SchemaAdmissionViolation::UnqualifiedProtectedObject(reason));
            }
        }
    }
    let tenant_role_names: BTreeSet<&str> =
        required_tenant_roles.iter().map(|r| r.as_str()).collect();

    let mut created_protected_tables: BTreeSet<String> = BTreeSet::new();
    let mut rls_states: BTreeMap<String, OrderedRlsState> = BTreeMap::new();
    let mut restrictive_policies: BTreeMap<(String, String), BTreeSet<String>> = BTreeMap::new();
    let mut permissive_policies: BTreeMap<(String, String), BTreeSet<String>> = BTreeMap::new();
    let mut resolver_restrictive_policies: BTreeSet<(String, String)> = BTreeSet::new();
    let mut resolver_permissive_policies: BTreeSet<(String, String)> = BTreeSet::new();
    let mut public_tables: BTreeSet<String> = BTreeSet::new();
    let mut missing_with_check_tables: BTreeSet<String> = BTreeSet::new();
    let mut fallback_tables: BTreeSet<String> = BTreeSet::new();
    let mut drifted_tables: BTreeSet<String> = BTreeSet::new();

    let expected_pred = normalize_predicate_compact(RLS_RESTRICTIVE_TENANT_PREDICATE);
    let expected_resolver_pred = lex_sql_script(RLS_RESOLVER_TENANT_DISCOVERY_PREDICATE)
        .ok()
        .and_then(|stmts| stmts.into_iter().next())
        .map(|toks| render_tokens_compact(&toks))
        .unwrap_or_default();

    for tokens in &statements {
        if tokens.is_empty() {
            continue;
        }

        // CREATE SCHEMA [IF NOT EXISTS] "munio"
        if let Some(after_cs) = strip_kws(tokens, &["create", "schema"]) {
            let after_opt = strip_kws(after_cs, &["if", "not", "exists"]).unwrap_or(after_cs);
            if after_opt.len() != 1 || after_opt[0].ident_lower().as_deref() != Some(MUNIO_SCHEMA) {
                violations.push(SchemaAdmissionViolation::UnrecognizedDdl(
                    "only `CREATE SCHEMA [IF NOT EXISTS] \"munio\"` is admitted".to_owned(),
                ));
            }
            continue;
        }

        // GRANT ... / REVOKE ...
        if tokens[0].is_kw("grant") {
            validate_grant_statement(tokens, &admitted_sd_set, &mut violations);
            continue;
        }
        if tokens[0].is_kw("revoke") {
            validate_revoke_statement(tokens, &mut violations);
            continue;
        }

        // CREATE [UNIQUE] INDEX [IF NOT EXISTS] <name> ON "munio"."<table>" ...
        if let Some(after_ci) = strip_kws(tokens, &["create", "unique", "index"])
            .or_else(|| strip_kws(tokens, &["create", "index"]))
        {
            if let Some(on_pos) = after_ci.iter().position(|t| t.is_kw("on"))
                && let Some((schema_opt, table, _)) = parse_qualified_name(&after_ci[on_pos + 1..])
            {
                match schema_opt.as_deref() {
                    None => violations.push(SchemaAdmissionViolation::UnqualifiedProtectedObject(
                        format!("CREATE INDEX ON `{table}`"),
                    )),
                    Some(MUNIO_SCHEMA) => {}
                    Some(other) => violations.push(SchemaAdmissionViolation::UnrecognizedDdl(
                        format!("CREATE INDEX on non-munio table `{other}.{table}`"),
                    )),
                }
            } else {
                violations.push(SchemaAdmissionViolation::UnrecognizedDdl(
                    "malformed CREATE INDEX statement".to_owned(),
                ));
            }
            continue;
        }

        // CREATE TABLE [IF NOT EXISTS] "munio"."<table>" (...)
        if let Some(after_create_table) = strip_kws(tokens, &["create", "table"]) {
            let after_opt = strip_kws(after_create_table, &["if", "not", "exists"])
                .unwrap_or(after_create_table);
            if let Some((schema_opt, table, _)) = parse_qualified_name(after_opt) {
                match schema_opt.as_deref() {
                    None => {
                        violations.push(SchemaAdmissionViolation::UnqualifiedProtectedObject(
                            format!("CREATE TABLE `{table}`"),
                        ));
                    }
                    Some(MUNIO_SCHEMA) => {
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
                    Some(other) => {
                        violations.push(SchemaAdmissionViolation::UnrecognizedDdl(format!(
                            "CREATE TABLE on non-munio schema `{other}.{table}`"
                        )));
                    }
                }
            } else {
                violations.push(SchemaAdmissionViolation::UnrecognizedDdl(
                    "malformed CREATE TABLE statement".to_owned(),
                ));
            }
            continue;
        }

        // DROP TABLE [IF EXISTS] <name> [, ...] -> always rejected; also resets protected state
        if let Some(after_drop_table) = strip_kws(tokens, &["drop", "table"]) {
            let mut rest =
                strip_kws(after_drop_table, &["if", "exists"]).unwrap_or(after_drop_table);
            let mut emitted = false;
            while !rest.is_empty() {
                let Some((schema_opt, table, after_name)) = parse_qualified_name(rest) else {
                    break;
                };
                if schema_opt.as_deref() == Some(MUNIO_SCHEMA) && protected_set.contains(&table) {
                    emitted = true;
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
            if !emitted {
                violations.push(SchemaAdmissionViolation::UnrecognizedDdl(
                    "DROP TABLE is forbidden".to_owned(),
                ));
            }
            continue;
        }

        // ALTER TABLE [IF EXISTS] [ONLY] "munio"."<table>" <single RLS action>
        if let Some(after_alter_table) = strip_kws(tokens, &["alter", "table"]) {
            let (has_if_exists, after_ie) = match strip_kws(after_alter_table, &["if", "exists"]) {
                Some(tail) => (true, tail),
                None => (false, after_alter_table),
            };
            let after_only = strip_kws(after_ie, &["only"]).unwrap_or(after_ie);
            if let Some((schema_opt, table, action)) = parse_qualified_name(after_only) {
                match schema_opt.as_deref() {
                    None => {
                        violations.push(SchemaAdmissionViolation::UnqualifiedProtectedObject(
                            format!("ALTER TABLE `{table}`"),
                        ));
                    }
                    Some(MUNIO_SCHEMA) if protected_set.contains(&table) => {
                        if has_if_exists {
                            if tokens_contain_rls_downgrade(action) {
                                let entry = rls_states.entry(table.clone()).or_default();
                                *entry = apply_ordered_rls_op(*entry, OrderedRlsOp::DisableRls);
                            }
                            violations.push(SchemaAdmissionViolation::UnrecognizedDdl(format!(
                                "ALTER TABLE IF EXISTS on protected table `{table}`"
                            )));
                        } else if tokens_match_kws(action, &["enable", "row", "level", "security"])
                        {
                            let entry = rls_states.entry(table).or_default();
                            *entry = apply_ordered_rls_op(*entry, OrderedRlsOp::EnableRls);
                        } else if tokens_match_kws(action, &["force", "row", "level", "security"]) {
                            let entry = rls_states.entry(table).or_default();
                            *entry = apply_ordered_rls_op(*entry, OrderedRlsOp::ForceRls);
                        } else if tokens_match_kws(action, &["disable", "row", "level", "security"])
                        {
                            let entry = rls_states.entry(table).or_default();
                            *entry = apply_ordered_rls_op(*entry, OrderedRlsOp::DisableRls);
                        } else if tokens_match_kws(
                            action,
                            &["no", "force", "row", "level", "security"],
                        ) {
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
                    }
                    Some(MUNIO_SCHEMA) => {
                        if has_if_exists
                            || !(tokens_match_kws(action, &["enable", "row", "level", "security"])
                                || tokens_match_kws(action, &["force", "row", "level", "security"]))
                        {
                            violations.push(SchemaAdmissionViolation::UnrecognizedDdl(format!(
                                "unadmitted ALTER TABLE on `munio.{table}`"
                            )));
                        }
                    }
                    Some(other) => {
                        violations.push(SchemaAdmissionViolation::UnrecognizedDdl(format!(
                            "ALTER TABLE on non-munio table `{other}.{table}`"
                        )));
                    }
                }
            } else {
                violations.push(SchemaAdmissionViolation::UnrecognizedDdl(
                    "malformed ALTER TABLE statement".to_owned(),
                ));
            }
            continue;
        }

        // DROP POLICY [IF EXISTS] <name> ON <table> -> always rejected
        if let Some(after_drop_policy) = strip_kws(tokens, &["drop", "policy"]) {
            let after_ie =
                strip_kws(after_drop_policy, &["if", "exists"]).unwrap_or(after_drop_policy);
            if let Some(policy) = after_ie.first().and_then(SqlToken::ident_lower)
                && let Some(on_pos) = after_ie.iter().position(|t| t.is_kw("on"))
                && let Some((schema_opt, table, _)) = parse_qualified_name(&after_ie[on_pos + 1..])
                && schema_opt.as_deref() == Some(MUNIO_SCHEMA)
                && protected_set.contains(&table)
            {
                let was_r = restrictive_policies
                    .remove(&(table.clone(), policy.clone()))
                    .is_some();
                let was_p = permissive_policies
                    .remove(&(table.clone(), policy.clone()))
                    .is_some();
                resolver_restrictive_policies.remove(&(table.clone(), policy.clone()));
                resolver_permissive_policies.remove(&(table.clone(), policy.clone()));
                let entry = rls_states.entry(table.clone()).or_default();
                *entry = record_policy_drop(*entry, was_r, was_p);
                violations.push(SchemaAdmissionViolation::DroppedOrAlteredProtectedPolicy {
                    table,
                    policy,
                });
            } else {
                violations.push(SchemaAdmissionViolation::UnrecognizedDdl(
                    "DROP POLICY is forbidden".to_owned(),
                ));
            }
            continue;
        }

        // ALTER POLICY <name> ON <table> ... -> always rejected
        if let Some(after_alter_policy) = strip_kws(tokens, &["alter", "policy"]) {
            if let Some(policy) = after_alter_policy.first().and_then(SqlToken::ident_lower)
                && let Some(on_pos) = after_alter_policy.iter().position(|t| t.is_kw("on"))
                && let Some((schema_opt, table, _)) =
                    parse_qualified_name(&after_alter_policy[on_pos + 1..])
                && schema_opt.as_deref() == Some(MUNIO_SCHEMA)
                && protected_set.contains(&table)
            {
                let was_r = restrictive_policies
                    .remove(&(table.clone(), policy.clone()))
                    .is_some();
                let was_p = permissive_policies
                    .remove(&(table.clone(), policy.clone()))
                    .is_some();
                resolver_restrictive_policies.remove(&(table.clone(), policy.clone()));
                resolver_permissive_policies.remove(&(table.clone(), policy.clone()));
                let entry = rls_states.entry(table.clone()).or_default();
                *entry = record_policy_drop(*entry, was_r, was_p);
                violations.push(SchemaAdmissionViolation::DroppedOrAlteredProtectedPolicy {
                    table,
                    policy,
                });
            } else {
                violations.push(SchemaAdmissionViolation::UnrecognizedDdl(
                    "ALTER POLICY is forbidden".to_owned(),
                ));
            }
            continue;
        }

        // CREATE POLICY <name> ON "munio"."<table>" ...
        if let Some(after_create_policy) = strip_kws(tokens, &["create", "policy"]) {
            let Some(policy) = after_create_policy.first().and_then(SqlToken::ident_lower) else {
                violations.push(SchemaAdmissionViolation::UnrecognizedDdl(
                    "malformed CREATE POLICY missing policy name".to_owned(),
                ));
                continue;
            };
            let Some(on_pos) = after_create_policy.iter().position(|t| t.is_kw("on")) else {
                violations.push(SchemaAdmissionViolation::UnrecognizedDdl(
                    "malformed CREATE POLICY missing ON clause".to_owned(),
                ));
                continue;
            };
            let Some((schema_opt, table, clause_tokens)) =
                parse_qualified_name(&after_create_policy[on_pos + 1..])
            else {
                violations.push(SchemaAdmissionViolation::UnrecognizedDdl(
                    "malformed CREATE POLICY missing table name".to_owned(),
                ));
                continue;
            };
            let Some(schema) = schema_opt else {
                violations.push(SchemaAdmissionViolation::UnqualifiedProtectedObject(
                    format!("CREATE POLICY `{policy}` ON `{table}`"),
                ));
                continue;
            };
            if schema != MUNIO_SCHEMA {
                violations.push(SchemaAdmissionViolation::UnrecognizedDdl(format!(
                    "CREATE POLICY `{policy}` on non-munio table `{schema}.{table}`"
                )));
                continue;
            }
            if !protected_set.contains(&table) {
                violations.push(SchemaAdmissionViolation::UnrecognizedDdl(format!(
                    "CREATE POLICY `{policy}` on non-protected table `munio.{table}`"
                )));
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
            let mut applies_to_resolver = false;
            for role in &policy_roles {
                if role == "public" {
                    targets_public = true;
                } else if role == RuntimeRole::Resolver.as_str() {
                    applies_to_resolver = true;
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

            if applies_to_resolver {
                let resolver_using_ok = using_tokens
                    .is_some_and(|u| render_tokens_compact(u) == expected_resolver_pred);
                if table != CoreTable::Tenants.as_str()
                    || !is_select_only
                    || with_check_tokens.is_some()
                    || !resolver_using_ok
                {
                    drifted_tables.insert(table.clone());
                    violations.push(SchemaAdmissionViolation::PredicateDrift {
                        table: table.clone(),
                        policy: policy.clone(),
                    });
                } else if is_restrictive {
                    resolver_restrictive_policies.insert((table.clone(), policy.clone()));
                } else {
                    resolver_permissive_policies.insert((table.clone(), policy.clone()));
                }
            }
            continue;
        }

        // ALTER VIEW [IF EXISTS] "munio"."<name>" SET (security_invoker = true|on|1)
        if let Some(after_alter_view) = strip_kws(tokens, &["alter", "view"]) {
            let (has_if_exists, after_ie) = match strip_kws(after_alter_view, &["if", "exists"]) {
                Some(tail) => (true, tail),
                None => (false, after_alter_view),
            };
            if let Some((schema_opt, view_name, rest)) = parse_qualified_name(after_ie) {
                match schema_opt.as_deref() {
                    None => violations.push(SchemaAdmissionViolation::UnqualifiedProtectedObject(
                        format!("ALTER VIEW `{view_name}`"),
                    )),
                    Some(MUNIO_SCHEMA) => {
                        if tokens_weaken_security_invoker(rest) {
                            violations.push(SchemaAdmissionViolation::ViewSecurityInvokerWeakened(
                                view_name,
                            ));
                        } else if has_if_exists {
                            violations.push(SchemaAdmissionViolation::UnrecognizedDdl(format!(
                                "ALTER VIEW IF EXISTS on `{view_name}`"
                            )));
                        } else if let Some(after_set) = strip_kws(rest, &["set"])
                            && let Some((relopts, tail)) = extract_paren_tokens(after_set)
                            && tail.is_empty()
                            && tokens_have_security_invoker_enabled(relopts)
                        {
                            // Admitted exact `ALTER VIEW "munio"."<v>" SET (security_invoker = true|on|1)`.
                        } else {
                            violations.push(SchemaAdmissionViolation::UnrecognizedDdl(format!(
                                "unadmitted ALTER VIEW on `{view_name}`"
                            )));
                        }
                    }
                    Some(other) => violations.push(SchemaAdmissionViolation::UnrecognizedDdl(
                        format!("ALTER VIEW on non-munio view `{other}.{view_name}`"),
                    )),
                }
            } else {
                violations.push(SchemaAdmissionViolation::UnrecognizedDdl(
                    "malformed ALTER VIEW statement".to_owned(),
                ));
            }
            continue;
        }

        // CREATE [OR REPLACE] VIEW "munio"."<name>" WITH (security_invoker = true|on|1) AS ...
        if let Some(after_cv) = strip_kws(tokens, &["create", "or", "replace", "view"])
            .or_else(|| strip_kws(tokens, &["create", "view"]))
        {
            let Some((schema_opt, view_name, after_name)) = parse_qualified_name(after_cv) else {
                violations.push(
                    SchemaAdmissionViolation::OwnerPrivilegedViewWithoutSecurityInvoker(
                        "<unnamed>".to_owned(),
                    ),
                );
                continue;
            };
            let Some(schema) = schema_opt else {
                violations.push(SchemaAdmissionViolation::UnqualifiedProtectedObject(
                    format!("CREATE VIEW `{view_name}`"),
                ));
                continue;
            };
            if schema != MUNIO_SCHEMA {
                violations.push(SchemaAdmissionViolation::UnrecognizedDdl(format!(
                    "CREATE VIEW on non-munio view `{schema}.{view_name}`"
                )));
                continue;
            }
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

        // ALTER FUNCTION "<schema>"."<name>"(<args>) ...
        if let Some(after_alter_fn) = strip_kws(tokens, &["alter", "function"]) {
            let Some((schema_opt, fn_name, rest)) = parse_qualified_name(after_alter_fn) else {
                violations.push(SchemaAdmissionViolation::UnrecognizedDdl(
                    "malformed ALTER FUNCTION statement".to_owned(),
                ));
                continue;
            };
            let Some(schema) = schema_opt else {
                violations.push(SchemaAdmissionViolation::UnqualifiedProtectedObject(
                    format!("ALTER FUNCTION `{fn_name}`"),
                ));
                continue;
            };
            let Some((arg_tokens, actions)) = extract_paren_tokens(rest) else {
                violations.push(SchemaAdmissionViolation::UnrecognizedDdl(format!(
                    "ALTER FUNCTION `{schema}.{fn_name}` missing argument list"
                )));
                continue;
            };
            let canonical_sig =
                match canonicalize_fn_signature_from_tokens(&schema, &fn_name, arg_tokens) {
                    Ok(sig) => sig,
                    Err(reason) => {
                        violations.push(SchemaAdmissionViolation::UnrecognizedDdl(reason));
                        continue;
                    }
                };
            let has_forbidden_alter_clause = actions.windows(2).any(|w| {
                (w[0].is_kw("owner") && w[1].is_kw("to"))
                    || (w[0].is_kw("set") && w[1].is_kw("schema"))
                    || (w[0].is_kw("rename") && w[1].is_kw("to"))
                    || (w[0].is_kw("from") && w[1].is_kw("current"))
            });
            if has_forbidden_alter_clause {
                violations.push(SchemaAdmissionViolation::UnrecognizedDdl(format!(
                    "forbidden ALTER FUNCTION clause on `{canonical_sig}`"
                )));
                continue;
            }
            if tokens_have_security_definer(actions) {
                if !admitted_sd_set.contains(&canonical_sig) {
                    violations.push(SchemaAdmissionViolation::UnadmittedSecurityDefiner(
                        canonical_sig,
                    ));
                } else if !header_pins_pg_catalog_pg_temp_search_path(actions) {
                    violations.push(
                        SchemaAdmissionViolation::AdmittedFunctionMissingPinnedSearchPath(
                            canonical_sig,
                        ),
                    );
                }
            } else if admitted_sd_set.contains(&canonical_sig)
                && !header_pins_pg_catalog_pg_temp_search_path(actions)
            {
                violations.push(
                    SchemaAdmissionViolation::AdmittedFunctionMissingPinnedSearchPath(
                        canonical_sig,
                    ),
                );
            } else {
                violations.push(SchemaAdmissionViolation::UnrecognizedDdl(format!(
                    "unadmitted ALTER FUNCTION on `{canonical_sig}`"
                )));
            }
            continue;
        }

        // CREATE [OR REPLACE] FUNCTION "<schema>"."<name>"(<args>) ...
        if let Some(after_cf) = strip_kws(tokens, &["create", "or", "replace", "function"])
            .or_else(|| strip_kws(tokens, &["create", "function"]))
        {
            let Some((schema_opt, fn_name, rest)) = parse_qualified_name(after_cf) else {
                violations.push(SchemaAdmissionViolation::UnrecognizedDdl(
                    "malformed CREATE FUNCTION statement".to_owned(),
                ));
                continue;
            };
            let Some(schema) = schema_opt else {
                violations.push(SchemaAdmissionViolation::UnqualifiedProtectedObject(
                    format!("CREATE FUNCTION `{fn_name}`"),
                ));
                continue;
            };
            let Some((arg_tokens, decl_tail)) = extract_paren_tokens(rest) else {
                violations.push(SchemaAdmissionViolation::UnrecognizedDdl(format!(
                    "CREATE FUNCTION `{schema}.{fn_name}` missing argument list"
                )));
                continue;
            };
            let canonical_sig =
                match canonicalize_fn_signature_from_tokens(&schema, &fn_name, arg_tokens) {
                    Ok(sig) => sig,
                    Err(reason) => {
                        violations.push(SchemaAdmissionViolation::UnrecognizedDdl(reason));
                        continue;
                    }
                };
            let as_pos = decl_tail.iter().position(|t| t.is_kw("as"));
            let header_tokens = as_pos.map_or(decl_tail, |pos| &decl_tail[..pos]);
            let trailing_tokens = as_pos
                .and_then(|pos| decl_tail.get(pos + 2..))
                .unwrap_or(&[]);
            let mut combined_attrs = header_tokens.to_vec();
            combined_attrs.extend_from_slice(trailing_tokens);

            if tokens_have_security_definer(&combined_attrs) {
                if !admitted_sd_set.contains(&canonical_sig) {
                    violations.push(SchemaAdmissionViolation::UnadmittedSecurityDefiner(
                        canonical_sig,
                    ));
                } else {
                    if !header_pins_pg_catalog_pg_temp_search_path(&combined_attrs) {
                        violations.push(
                            SchemaAdmissionViolation::AdmittedFunctionMissingPinnedSearchPath(
                                canonical_sig.clone(),
                            ),
                        );
                    }
                    match extract_function_body_literal(decl_tail) {
                        None => {
                            violations.push(
                                SchemaAdmissionViolation::AdmittedFunctionMutatesGucOrExecutesDynamicSql(
                                    canonical_sig,
                                ),
                            );
                        }
                        Some(body) => match lex_sql_script(body) {
                            Err(_) => {
                                violations.push(
                                    SchemaAdmissionViolation::AdmittedFunctionMutatesGucOrExecutesDynamicSql(
                                        canonical_sig,
                                    ),
                                );
                            }
                            Ok(body_stmts) => {
                                let unsafe_body =
                                    body_stmts.iter().any(|st| function_body_is_unsafe(st));
                                if unsafe_body {
                                    violations.push(
                                        SchemaAdmissionViolation::AdmittedFunctionMutatesGucOrExecutesDynamicSql(
                                            canonical_sig,
                                        ),
                                    );
                                }
                            }
                        },
                    }
                }
            } else if schema != MUNIO_SCHEMA {
                violations.push(SchemaAdmissionViolation::UnrecognizedDdl(format!(
                    "CREATE FUNCTION on non-munio function `{canonical_sig}`"
                )));
            } else if !header_pins_pg_catalog_pg_temp_search_path(&combined_attrs) {
                violations.push(
                    SchemaAdmissionViolation::AdmittedFunctionMissingPinnedSearchPath(
                        canonical_sig,
                    ),
                );
            }
            continue;
        }

        // Strict positive DDL allowlist: fail closed unconditionally on EVERY unrecognized statement.
        let head = tokens
            .first()
            .and_then(SqlToken::ident_lower)
            .unwrap_or_else(|| "<unknown>".to_owned());
        violations.push(SchemaAdmissionViolation::UnrecognizedDdl(format!(
            "unadmitted DDL/SQL statement `{head}`"
        )));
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

    if protected_set.contains(CoreTable::Tenants.as_str()) {
        if resolver_restrictive_policies.is_empty() {
            violations.push(SchemaAdmissionViolation::MissingRestrictivePolicy {
                table: CoreTable::Tenants.as_str().to_owned(),
                role: RuntimeRole::Resolver.as_str().to_owned(),
            });
        }
        if resolver_permissive_policies.is_empty() {
            violations.push(SchemaAdmissionViolation::MissingPermissivePolicy {
                table: CoreTable::Tenants.as_str().to_owned(),
                role: RuntimeRole::Resolver.as_str().to_owned(),
            });
        }
    }

    let expected_prefix = normalize_ws_lower(GUARD_CTE_PREFIX);
    let admitted_templates: BTreeSet<String> = QueryTemplate::ALL
        .iter()
        .map(|t| normalize_ws_lower(t.sql()))
        .chain(
            InternalQueryTemplate::ALL
                .iter()
                .map(|t| normalize_ws_lower(t.sql())),
        )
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

fn pg_decompiled_resolver_predicate_is_canonical(expr: &str) -> bool {
    normalize_ws_lower(expr)
        == normalize_ws_lower(RLS_RESOLVER_TENANT_DISCOVERY_PREDICATE_PG_NORMALIZED)
}

/// Type-state proof that a PostgreSQL connection has passed BOTH runtime role posture
/// verification ([`VerifiedRoleConnection`]) AND live installed catalog RLS posture verification
/// ([`verify_installed_catalog_rls_posture`]).
///
/// [`crate::tenant_tx::TenantTx`] and all PostgreSQL persistence stores require a
/// [`VerifiedCatalogConnection`] so runtime code can never execute tenant queries against an
/// unverified or drifted catalog.
pub struct VerifiedCatalogConnection<C: PgConnection> {
    inner: VerifiedRoleConnection<C>,
}

impl<C: PgConnection> VerifiedCatalogConnection<C> {
    /// Verify the live installed PostgreSQL catalog on `conn` against Munio's closed canonical
    /// core tables, runtime roles, resolver policies, least-privilege grants, `munio_guc_guard`
    /// integrity, and zero triggers/rules, and promote it into a [`VerifiedCatalogConnection`].
    /// Poisons `conn` on any verification or wire failure.
    ///
    /// # Errors
    ///
    /// Returns [`PgStoreError::CatalogVerificationFailed`], [`PgStoreError::ConnectionPoisoned`],
    /// or a wire/server error.
    pub fn verify(mut conn: VerifiedRoleConnection<C>) -> Result<Self, PgStoreError> {
        verify_installed_catalog_rls_posture(&mut conn)?;
        Ok(Self { inner: conn })
    }

    /// Re-verify the live installed PostgreSQL catalog on an existing
    /// [`VerifiedCatalogConnection`].
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`Self::verify`].
    pub fn reverify(&mut self) -> Result<(), PgStoreError> {
        verify_installed_catalog_rls_posture(&mut self.inner)
    }

    /// Return the authenticated and posture-verified runtime role.
    #[must_use]
    pub const fn role(&self) -> RuntimeRole {
        self.inner.role()
    }

    /// Return current connection health.
    #[must_use]
    pub fn health(&self) -> ConnectionHealth {
        self.inner.health()
    }

    /// Return the latest server-reported PostgreSQL transaction status.
    #[must_use]
    pub fn transaction_status(&self) -> PgTransactionStatus {
        self.inner.transaction_status()
    }

    /// Return PostgreSQL backend PID.
    #[must_use]
    pub fn backend_pid(&self) -> u32 {
        self.inner.backend_pid()
    }

    /// Return negotiated PostgreSQL server version.
    #[must_use]
    pub fn server_version(&self) -> Option<PgServerVersion> {
        self.inner.server_version()
    }

    /// Borrow the underlying connection read-only.
    #[must_use]
    pub fn connection(&self) -> &C {
        self.inner.connection()
    }

    /// Borrow the underlying [`VerifiedRoleConnection`] read-only.
    #[must_use]
    pub const fn verified_role(&self) -> &VerifiedRoleConnection<C> {
        &self.inner
    }

    pub(crate) fn conn_mut(&mut self) -> &mut C {
        self.inner.conn_mut()
    }

    /// Unwrap back into the underlying [`VerifiedRoleConnection`].
    #[must_use]
    pub fn into_verified_role(self) -> VerifiedRoleConnection<C> {
        self.inner
    }
}

/// Canonical dedicated PostgreSQL schema-migration role name (`munio_migrator`).
///
/// Separate from every [`RuntimeRole`]: runtime roles never hold `CREATE` on schema `munio` or
/// own schema objects, while `munio_migrator` owns DDL installation without superuser,
/// `BYPASSRLS`, `CREATEROLE`, `CREATEDB`, or `REPLICATION` privileges.
pub const MIGRATOR_ROLE_NAME: &str = "munio_migrator";

/// Live PostgreSQL posture query verifying `munio_migrator` identity and least-privilege flags.
pub const MIGRATOR_POSTURE_CHECK_SQL: &str = "SELECT current_user::text, session_user::text, \
     r.rolsuper, r.rolbypassrls, r.rolcreaterole, r.rolcreatedb, r.rolreplication \
     FROM pg_catalog.pg_roles r WHERE r.rolname = current_user";

/// Type-level proof that a PostgreSQL connection has passed server version floor enforcement,
/// statement-pooling refusal probing, and live [`MIGRATOR_ROLE_NAME`] identity/privilege posture
/// verification.
///
/// Only constructible via [`Self::establish`], making DDL installation with unverified or runtime
/// role connections unrepresentable.
pub struct VerifiedMigratorConnection<C: PgConnection> {
    conn: C,
}

impl<C: PgConnection> VerifiedMigratorConnection<C> {
    /// Verify `conn` as a least-privileged [`MIGRATOR_ROLE_NAME`] connection suitable for atomic
    /// admitted DDL installation.
    ///
    /// On any failure, `conn` is marked poisoned before returning the error.
    ///
    /// # Errors
    ///
    /// Returns [`PgStoreError::ConnectionPoisoned`], [`PgStoreError::UnsupportedServerVersion`],
    /// [`PgStoreError::StatementPoolingRefused`], [`PgStoreError::AuthenticationFailed`],
    /// [`PgStoreError::WireProtocol`], [`PgStoreError::TransportIo`], or
    /// [`PgStoreError::ServerError`].
    pub fn establish(mut conn: C) -> Result<Self, PgStoreError> {
        if conn.health() == ConnectionHealth::Poisoned {
            return Err(PgStoreError::ConnectionPoisoned);
        }
        if conn.transaction_status() != PgTransactionStatus::Idle {
            conn.mark_poisoned();
            return Err(PgStoreError::WireProtocol(
                "connection must be Idle before migrator posture verification".to_owned(),
            ));
        }
        let Some(version) = conn.server_version() else {
            conn.mark_poisoned();
            return Err(PgStoreError::WireProtocol(
                "missing PostgreSQL server_version on migrator connection".to_owned(),
            ));
        };
        if let Err(err) = crate::wire::enforce_postgres_version_floor(version) {
            conn.mark_poisoned();
            return Err(err);
        }
        match crate::wire::probe_connection_pooling(&mut conn) {
            Ok(crate::wire::PgBouncerMode::TransactionOrSession) => {}
            Ok(crate::wire::PgBouncerMode::StatementPooling) => {
                conn.mark_poisoned();
                return Err(PgStoreError::StatementPoolingRefused);
            }
            Err(err) => {
                conn.mark_poisoned();
                return Err(err);
            }
        }
        let posture_res = match conn.query_simple(MIGRATOR_POSTURE_CHECK_SQL) {
            Ok(res) => res,
            Err(err) => {
                conn.mark_poisoned();
                return Err(err);
            }
        };
        let Some(row) = posture_res.rows.first() else {
            conn.mark_poisoned();
            return Err(PgStoreError::WireProtocol(
                "migrator posture query returned no rows".to_owned(),
            ));
        };
        let current_user = match row.get_str(0) {
            Ok(v) => v,
            Err(err) => {
                conn.mark_poisoned();
                return Err(err);
            }
        };
        let session_user = match row.get_str(1) {
            Ok(v) => v,
            Err(err) => {
                conn.mark_poisoned();
                return Err(err);
            }
        };
        if current_user != MIGRATOR_ROLE_NAME || session_user != MIGRATOR_ROLE_NAME {
            conn.mark_poisoned();
            return Err(PgStoreError::AuthenticationFailed(format!(
                "expected migrator role `{MIGRATOR_ROLE_NAME}` (observed current_user=`{current_user}`, session_user=`{session_user}`)"
            )));
        }
        for (idx, flag_name) in [
            (2usize, "rolsuper"),
            (3, "rolbypassrls"),
            (4, "rolcreaterole"),
            (5, "rolcreatedb"),
            (6, "rolreplication"),
        ] {
            let flag = match row
                .get_str(idx)
                .and_then(|v| crate::roles::parse_pg_bool(v, flag_name))
            {
                Ok(v) => v,
                Err(err) => {
                    conn.mark_poisoned();
                    return Err(err);
                }
            };
            if flag {
                conn.mark_poisoned();
                return Err(PgStoreError::AuthenticationFailed(format!(
                    "migrator role `{MIGRATOR_ROLE_NAME}` must not hold `{flag_name}=true`"
                )));
            }
        }
        let members_res = match conn.query_simple(RuntimeRole::member_roles_check_sql()) {
            Ok(res) => res,
            Err(err) => {
                conn.mark_poisoned();
                return Err(err);
            }
        };
        if members_res.rows.is_empty() {
            conn.mark_poisoned();
            return Err(PgStoreError::WireProtocol(
                "migrator role membership query returned no rows".to_owned(),
            ));
        }
        for mrow in &members_res.rows {
            let member = match mrow.get_str(0) {
                Ok(v) if !v.is_empty() => v,
                Ok(_) => {
                    conn.mark_poisoned();
                    return Err(PgStoreError::WireProtocol(
                        "migrator role membership query returned empty role name".to_owned(),
                    ));
                }
                Err(err) => {
                    conn.mark_poisoned();
                    return Err(err);
                }
            };
            if member != MIGRATOR_ROLE_NAME {
                conn.mark_poisoned();
                return Err(PgStoreError::AuthenticationFailed(format!(
                    "migrator role `{MIGRATOR_ROLE_NAME}` holds forbidden role membership `{member}`"
                )));
            }
        }
        if conn.transaction_status() != PgTransactionStatus::Idle {
            conn.mark_poisoned();
            return Err(PgStoreError::WireProtocol(
                "migrator connection left non-Idle after posture verification".to_owned(),
            ));
        }
        Ok(Self { conn })
    }

    /// Return current connection health.
    #[must_use]
    pub fn health(&self) -> ConnectionHealth {
        self.conn.health()
    }

    /// Return the latest server-reported PostgreSQL transaction status.
    #[must_use]
    pub fn transaction_status(&self) -> PgTransactionStatus {
        self.conn.transaction_status()
    }

    /// Return PostgreSQL backend PID.
    #[must_use]
    pub fn backend_pid(&self) -> u32 {
        self.conn.backend_pid()
    }

    /// Return negotiated PostgreSQL server version.
    #[must_use]
    pub fn server_version(&self) -> Option<PgServerVersion> {
        self.conn.server_version()
    }

    /// Borrow the underlying connection read-only.
    #[must_use]
    pub fn connection(&self) -> &C {
        &self.conn
    }

    #[cfg(test)]
    pub(crate) fn conn_mut(&mut self) -> &mut C {
        &mut self.conn
    }

    /// Consume the proof and return the underlying connection.
    #[must_use]
    pub fn into_inner(self) -> C {
        self.conn
    }
}

/// Statically admit `sql_script` via [`validate_schema_admission`] and execute it atomically
/// inside a transaction using a posture-verified [`VerifiedMigratorConnection`].
///
/// # Errors
///
/// Returns [`PgStoreError::ConnectionPoisoned`], [`PgStoreError::SchemaAdmissionFailed`] before
/// touching the database if static admission fails, or a wire/server error (rolling back and
/// poisoning the connection on any execution failure).
pub fn install_admitted_ddl_script<C: PgConnection>(
    conn: &mut VerifiedMigratorConnection<C>,
    sql_script: &str,
    protected_tables: &[&str],
    required_tenant_roles: &[RuntimeRole],
    admitted_security_definer_fns: &[&str],
    query_templates: &[&str],
) -> Result<(), PgStoreError> {
    if conn.health() == ConnectionHealth::Poisoned {
        return Err(PgStoreError::ConnectionPoisoned);
    }
    if conn.transaction_status() != PgTransactionStatus::Idle {
        conn.conn.mark_poisoned();
        return Err(PgStoreError::WireProtocol(
            "DDL installation requires an idle connection outside any transaction block".to_owned(),
        ));
    }
    validate_schema_admission(
        sql_script,
        protected_tables,
        required_tenant_roles,
        admitted_security_definer_fns,
        query_templates,
    )?;

    let raw = &mut conn.conn;
    if let Err(err) = raw.query_simple("BEGIN") {
        raw.mark_poisoned();
        return Err(err);
    }
    if let Err(err) = raw.query_simple(sql_script) {
        if raw.health() == ConnectionHealth::Healthy {
            let _ = raw.query_simple("ROLLBACK");
        }
        raw.mark_poisoned();
        return Err(err);
    }
    match raw.query_simple("COMMIT") {
        Ok(res) => {
            if res.command_tag != "COMMIT" || raw.transaction_status() != PgTransactionStatus::Idle
            {
                raw.mark_poisoned();
                return Err(PgStoreError::WireProtocol(
                    "DDL installation COMMIT did not complete cleanly in Idle state".to_owned(),
                ));
            }
            Ok(())
        }
        Err(err) => {
            raw.mark_poisoned();
            Err(err)
        }
    }
}

/// Build, statically admit, and install [`CanonicalPgSchema`] atomically on a verified
/// [`VerifiedMigratorConnection`].
///
/// # Errors
///
/// Returns the same errors as [`CanonicalPgSchema::build`] and [`install_admitted_ddl_script`].
pub fn install_admitted_schema<C: PgConnection>(
    conn: &mut VerifiedMigratorConnection<C>,
) -> Result<CanonicalPgSchema, PgStoreError> {
    let schema = CanonicalPgSchema::build()?;
    let tables: Vec<&str> = CoreTable::ALL.iter().map(|t| t.as_str()).collect();
    let templates: Vec<&str> = QueryTemplate::ALL
        .iter()
        .map(|t| t.sql())
        .chain(InternalQueryTemplate::ALL.iter().map(|t| t.sql()))
        .collect();
    install_admitted_ddl_script(
        conn,
        schema.full_ddl(),
        &tables,
        RuntimeRole::TENANT_RUNTIME_ROLES,
        &[],
        &templates,
    )?;
    Ok(schema)
}

/// Verify the live installed PostgreSQL catalog (`pg_class`, `pg_policy`, `pg_proc`,
/// `pg_trigger`, `pg_rewrite`, and effective table/column/function privileges) on an idle,
/// posture-verified connection against Munio's closed canonical schema definition:
/// - Connection must be healthy and in [`PgTransactionStatus::Idle`] before and after inspection
///   (poisons on any violation or wire error).
/// - Every table in [`CoreTable::ALL`] in schema `munio` has both `relrowsecurity = true` and
///   `relforcerowsecurity = true`.
/// - Zero policies target `PUBLIC`, zero policies contain fallback predicates, every non-SELECT
///   policy carries a non-empty `WITH CHECK` expression, every `(table, role)` pair in
///   `CoreTable::ALL x RuntimeRole::TENANT_RUNTIME_ROLES` has both a restrictive and a permissive
///   `FOR ALL` policy with canonical `munio.tenant_id` predicates, and `munio_resolver` holds
///   canonical restrictive + permissive `FOR SELECT` policies strictly on `munio.tenants`.
/// - Every view in `munio` enables `security_invoker = true` (or `on`/`1`).
/// - Zero `SECURITY DEFINER` functions exist across non-system schemas.
/// - Every `TenantRlsDdl::rls_posture_check_sql()` and `ResolverRlsDdl::rls_posture_check_sql()`
///   returns `true`.
/// - Effective table and column privileges for `PUBLIC` and every role in [`RuntimeRole::ALL`]
///   match [`is_role_operation_admitted`] with zero `TRUNCATE`, `REFERENCES`, or `TRIGGER` grants.
/// - `munio.munio_guc_guard(text, text, bigint, text, text)` exists uniquely, returns `boolean`,
///   is `SECURITY INVOKER` `plpgsql`, pins `search_path=pg_catalog, pg_temp`, is owned by
///   [`MIGRATOR_ROLE_NAME`], matches the SHA-256 digest of [`render_guc_guard_body_sql`], denies
///   `EXECUTE` to `PUBLIC` and `munio_resolver`, and grants `EXECUTE` to all 7 tenant roles.
/// - Zero user triggers (`NOT tgisinternal`) and zero table rewrite rules exist in schema `munio`.
///
/// # Errors
///
/// Returns [`PgStoreError::CatalogVerificationFailed`] listing every catalog violation,
/// [`PgStoreError::ConnectionPoisoned`], or a transport/server error (poisoning `conn`).
pub fn verify_installed_catalog_rls_posture<C: PgConnection>(
    conn: &mut VerifiedRoleConnection<C>,
) -> Result<(), PgStoreError> {
    let tables: Vec<&str> = CoreTable::ALL.iter().map(|t| t.as_str()).collect();
    verify_installed_catalog_with_targets(conn, &tables, RuntimeRole::TENANT_RUNTIME_ROLES, &[])
}

fn verify_installed_catalog_with_targets<C: PgConnection>(
    conn: &mut VerifiedRoleConnection<C>,
    protected_tables: &[&str],
    required_tenant_roles: &[RuntimeRole],
    admitted_security_definer_fns: &[&str],
) -> Result<(), PgStoreError> {
    if conn.health() == ConnectionHealth::Poisoned {
        return Err(PgStoreError::ConnectionPoisoned);
    }
    let raw = conn.conn_mut();
    if raw.transaction_status() != PgTransactionStatus::Idle {
        raw.mark_poisoned();
        return Err(PgStoreError::WireProtocol(
            "catalog verification requires an idle connection outside any transaction block"
                .to_owned(),
        ));
    }

    let result = verify_installed_catalog_inner(
        raw,
        protected_tables,
        required_tenant_roles,
        admitted_security_definer_fns,
    );
    match result {
        Ok(()) => {
            if raw.transaction_status() != PgTransactionStatus::Idle {
                raw.mark_poisoned();
                return Err(PgStoreError::WireProtocol(
                    "catalog verification left connection in non-idle transaction state".to_owned(),
                ));
            }
            Ok(())
        }
        Err(err) => {
            raw.mark_poisoned();
            Err(err)
        }
    }
}

fn verify_installed_catalog_inner<C: PgConnection>(
    raw: &mut C,
    protected_tables: &[&str],
    required_tenant_roles: &[RuntimeRole],
    admitted_security_definer_fns: &[&str],
) -> Result<(), PgStoreError> {
    let mut issues = Vec::new();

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

    // 2. Check pg_policy rows for every protected table (tenant roles AND munio_resolver).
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
    let mut resolver_restrictive_seen = false;
    let mut resolver_permissive_seen = false;

    for row in &pol_res.rows {
        let table = row.get_str(0)?.to_ascii_lowercase();
        let policy = row.get_str(1)?;
        let is_permissive = matches!(row.get_str(2)?, "t" | "true");
        let cmd = row.get_str(3)?;
        let role = row.get_str(4)?.to_ascii_lowercase();
        let qual = row.get_str(5)?;
        let with_check = row.get_str(6)?;

        if role == RuntimeRole::Resolver.as_str() {
            if table != CoreTable::Tenants.as_str() {
                issues.push(format!(
                    "policy `{policy}` grants `munio_resolver` access on non-tenants table `munio.{table}`"
                ));
            } else if cmd != "r" {
                issues.push(format!(
                    "resolver policy `{policy}` on `munio.tenants` has polcmd `{cmd}` instead of `r`"
                ));
            } else if !with_check.trim().is_empty() {
                issues.push(format!(
                    "resolver policy `{policy}` on `munio.tenants` has unexpected WITH CHECK"
                ));
            } else if !pg_decompiled_resolver_predicate_is_canonical(qual) {
                issues.push(format!(
                    "resolver policy `{policy}` on `munio.tenants` drifted from canonical resolver predicate"
                ));
            } else if is_permissive {
                resolver_permissive_seen = true;
            } else {
                resolver_restrictive_seen = true;
            }
            continue;
        }

        if !protected_set.contains(&table) {
            continue;
        }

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

    if protected_set.contains(CoreTable::Tenants.as_str()) {
        if !resolver_restrictive_seen {
            issues.push(
                "table `munio.tenants` missing restrictive policy for `munio_resolver`".to_owned(),
            );
        }
        if !resolver_permissive_seen {
            issues.push(
                "table `munio.tenants` missing permissive policy for `munio_resolver`".to_owned(),
            );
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

    // 4. Check SECURITY DEFINER functions across ALL non-system schemas by canonical signature.
    let mut admitted_sd: BTreeSet<String> = BTreeSet::new();
    for &raw_sig in admitted_security_definer_fns {
        match canonicalize_admitted_fn_signature(raw_sig) {
            Ok(sig) => {
                admitted_sd.insert(sig);
            }
            Err(reason) => issues.push(reason),
        }
    }
    let fn_res = raw.query_simple(
        "SELECT n.nspname::text, p.proname::text, pg_catalog.oidvectortypes(p.proargtypes)::text, \
                COALESCE(p.prosrc, ''), COALESCE(array_to_string(p.proconfig, E'\\n'), '') \
         FROM pg_catalog.pg_proc p \
         JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace \
         WHERE n.nspname NOT IN ('pg_catalog', 'information_schema') AND p.prosecdef",
    )?;
    for row in &fn_res.rows {
        let nspname = row.get_str(0)?;
        let proname = row.get_str(1)?;
        let argtypes = row.get_str(2)?;
        let prosrc = row.get_str(3)?;
        let proconfig = row.get_str(4)?;
        let canonical_sig = match canonicalize_oidvectortypes_signature(nspname, proname, argtypes)
        {
            Ok(sig) => sig,
            Err(reason) => {
                issues.push(reason);
                continue;
            }
        };
        if !admitted_sd.contains(&canonical_sig) {
            issues.push(format!(
                "unadmitted SECURITY DEFINER function `{canonical_sig}`"
            ));
        } else {
            if !proconfig_pins_pg_catalog_pg_temp_search_path(proconfig) {
                issues.push(format!(
                    "admitted SECURITY DEFINER function `{canonical_sig}` lacks pinned search_path=pg_catalog, pg_temp"
                ));
            }
            let unsafe_body = match lex_sql_script(prosrc) {
                Err(_) => true,
                Ok(stmts) => stmts.iter().any(|st| function_body_is_unsafe(st)),
            };
            if unsafe_body {
                issues.push(format!(
                    "admitted SECURITY DEFINER function `{canonical_sig}` body mutates GUC or executes dynamic SQL"
                ));
            }
        }
    }

    // 5. Execute canonical TenantRlsDdl::rls_posture_check_sql() per (protected_table, role) and
    //    ResolverRlsDdl::rls_posture_check_sql() for munio_resolver on munio.tenants.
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

    if protected_set.contains(CoreTable::Tenants.as_str()) {
        let resolver_ddl = ResolverRlsDdl::new(
            MUNIO_SCHEMA,
            CoreTable::Tenants.as_str(),
            RuntimeRole::Resolver.as_str(),
            RuntimeRole::App.as_str(),
            "rls_r_tenants_munio_resolver",
            "rls_p_tenants_munio_resolver",
            ResolverLookupScope::TenantDiscovery,
        )?;
        let res = raw.query_simple(&resolver_ddl.rls_posture_check_sql())?;
        let valid = res
            .rows
            .first()
            .and_then(|r| r.get_str(0).ok())
            .is_some_and(|v| matches!(v, "t" | "true"));
        if !valid {
            issues.push(
                "canonical resolver RLS posture check failed for `munio.tenants` role `munio_resolver`"
                    .to_owned(),
            );
        }
    }

    // 6. Verify exact effective table and column privileges for PUBLIC and every runtime role
    //    across all protected core tables.
    let all_role_literals = RuntimeRole::ALL
        .iter()
        .map(|r| format!("'{}'", r.as_str()))
        .collect::<Vec<_>>()
        .join(", ");
    let priv_sql = format!(
        "SELECT tbl.relname::text, r.rolname::text, priv.p::text, \
                pg_catalog.has_table_privilege(r.rolname, tbl.oid, priv.p), \
                CASE WHEN priv.p IN ('SELECT', 'INSERT', 'UPDATE', 'REFERENCES') \
                     THEN pg_catalog.has_any_column_privilege(r.rolname, tbl.oid, priv.p) \
                     ELSE false END \
         FROM pg_catalog.pg_class tbl \
         JOIN pg_catalog.pg_namespace n ON n.oid = tbl.relnamespace \
         CROSS JOIN (\
           SELECT 'public'::text AS rolname \
           UNION ALL \
           SELECT rolname::text FROM pg_catalog.pg_roles WHERE rolname IN ({all_role_literals})\
         ) r \
         CROSS JOIN (VALUES ('SELECT'), ('INSERT'), ('UPDATE'), ('DELETE'), ('TRUNCATE'), ('REFERENCES'), ('TRIGGER')) AS priv(p) \
         WHERE n.nspname = 'munio' AND tbl.relkind IN ('r', 'p')"
    );
    let priv_res = raw.query_simple(&priv_sql)?;
    let mut seen_privs: BTreeSet<(String, String, String)> = BTreeSet::new();
    for row in &priv_res.rows {
        let table = row.get_str(0)?.to_ascii_lowercase();
        let role_name = row.get_str(1)?.to_ascii_lowercase();
        let priv_name = row.get_str(2)?.to_ascii_uppercase();
        let has_table = matches!(row.get_str(3)?, "t" | "true");
        let has_col = matches!(row.get_str(4)?, "t" | "true");
        seen_privs.insert((table.clone(), role_name.clone(), priv_name.clone()));

        if !protected_set.contains(&table) {
            continue;
        }
        if role_name == "public" {
            if has_table || has_col {
                issues.push(format!(
                    "PUBLIC holds forbidden privilege `{priv_name}` on `munio.{table}`"
                ));
            }
            continue;
        }
        if matches!(priv_name.as_str(), "TRUNCATE" | "REFERENCES" | "TRIGGER") {
            if has_table || has_col {
                issues.push(format!(
                    "role `{role_name}` holds forbidden privilege `{priv_name}` on `munio.{table}`"
                ));
            }
            continue;
        }
        let op = match priv_name.as_str() {
            "SELECT" => RoleOperation::Select,
            "INSERT" => RoleOperation::Insert,
            "UPDATE" => RoleOperation::Update,
            "DELETE" => RoleOperation::Delete,
            other => {
                issues.push(format!(
                    "unexpected privilege `{other}` reported for `{role_name}` on `munio.{table}`"
                ));
                continue;
            }
        };
        if let (Some(core_table), Some(rt_role)) =
            (CoreTable::parse(&table), RuntimeRole::parse(&role_name))
        {
            let admitted = is_role_operation_admitted(rt_role, core_table, op);
            if !admitted && (has_table || has_col) {
                issues.push(format!(
                    "role `{role_name}` holds unadmitted privilege `{priv_name}` on `munio.{table}`"
                ));
            } else if admitted && !has_table {
                issues.push(format!(
                    "role `{role_name}` missing admitted privilege `{priv_name}` on `munio.{table}`"
                ));
            }
        }
    }
    for &table in protected_tables {
        let key = table.to_ascii_lowercase();
        if CoreTable::parse(&key).is_none() {
            continue;
        }
        for role_name in
            std::iter::once("public").chain(RuntimeRole::ALL.iter().map(|r| r.as_str()))
        {
            for priv_name in [
                "SELECT",
                "INSERT",
                "UPDATE",
                "DELETE",
                "TRUNCATE",
                "REFERENCES",
                "TRIGGER",
            ] {
                if !seen_privs.contains(&(key.clone(), role_name.to_owned(), priv_name.to_owned()))
                {
                    issues.push(format!(
                        "missing privilege verification row for `{role_name}` `{priv_name}` on `munio.{key}`"
                    ));
                }
            }
        }
    }

    // 7. Verify `munio.munio_guc_guard` uniqueness, signature, return type, SECURITY INVOKER,
    //    language, pinned search_path, migrator ownership, canonical body SHA-256, and EXECUTE
    //    grants.
    let tenant_role_literals = RuntimeRole::TENANT_RUNTIME_ROLES
        .iter()
        .map(|r| format!("'{}'", r.as_str()))
        .collect::<Vec<_>>()
        .join(", ");
    let guard_sql = format!(
        "SELECT pg_catalog.oidvectortypes(p.proargtypes)::text, \
                pg_catalog.format_type(p.prorettype, NULL)::text, \
                p.prosecdef, \
                l.lanname::text, \
                COALESCE(array_to_string(p.proconfig, E'\\n'), ''), \
                pg_catalog.pg_get_userbyid(p.proowner)::text, \
                COALESCE(p.prosrc, ''), \
                pg_catalog.has_function_privilege('public', p.oid, 'EXECUTE'), \
                pg_catalog.has_function_privilege('munio_resolver', p.oid, 'EXECUTE'), \
                (\
                  SELECT bool_and(pg_catalog.has_function_privilege(r.rolname, p.oid, 'EXECUTE')) \
                  FROM pg_catalog.pg_roles r WHERE r.rolname IN ({tenant_role_literals})\
                ), \
                (\
                  SELECT count(*)::bigint \
                  FROM pg_catalog.pg_roles r WHERE r.rolname IN ({tenant_role_literals})\
                ) \
         FROM pg_catalog.pg_proc p \
         JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace \
         JOIN pg_catalog.pg_language l ON l.oid = p.prolang \
         WHERE n.nspname = 'munio' AND p.proname = 'munio_guc_guard'"
    );
    let guard_res = raw.query_simple(&guard_sql)?;
    if guard_res.rows.len() != 1 {
        issues.push(format!(
            "expected exactly 1 `munio.munio_guc_guard` function in catalog, found {}",
            guard_res.rows.len()
        ));
    } else {
        let row = &guard_res.rows[0];
        let argtypes = row.get_str(0)?;
        let rettype = row.get_str(1)?.to_ascii_lowercase();
        let prosecdef = matches!(row.get_str(2)?, "t" | "true");
        let lang = row.get_str(3)?.to_ascii_lowercase();
        let proconfig = row.get_str(4)?;
        let owner = row.get_str(5)?;
        let prosrc = row.get_str(6)?;
        let public_exec = matches!(row.get_str(7)?, "t" | "true");
        let resolver_exec = matches!(row.get_str(8)?, "t" | "true");
        let tenant_exec_all = matches!(row.get_str(9)?, "t" | "true");
        let tenant_role_count: usize = row.get_str(10)?.parse().unwrap_or(0);

        let sig_ok = canonicalize_oidvectortypes_signature("munio", "munio_guc_guard", argtypes)
            .is_ok_and(|s| s == "munio.munio_guc_guard(text, text, bigint, text, text)");
        if !sig_ok {
            issues.push(format!(
                "`munio.munio_guc_guard` has unexpected argument signature `{argtypes}`"
            ));
        }
        if rettype != "boolean" {
            issues.push(format!(
                "`munio.munio_guc_guard` has unexpected return type `{rettype}`"
            ));
        }
        if prosecdef {
            issues.push("`munio.munio_guc_guard` must be SECURITY INVOKER".to_owned());
        }
        if lang != "plpgsql" {
            issues.push(format!(
                "`munio.munio_guc_guard` has unexpected language `{lang}`"
            ));
        }
        if !proconfig_pins_pg_catalog_pg_temp_search_path(proconfig) {
            issues.push(
                "`munio.munio_guc_guard` lacks pinned search_path=pg_catalog, pg_temp".to_owned(),
            );
        }
        if owner != MIGRATOR_ROLE_NAME {
            issues.push(format!(
                "`munio.munio_guc_guard` owner `{owner}` does not match `{MIGRATOR_ROLE_NAME}`"
            ));
        }
        let expected_body = render_guc_guard_body_sql();
        let expected_digest = try_sha256(expected_body.trim().as_bytes())
            .map_err(|e| PgStoreError::WireProtocol(format!("hash expected guard body: {e}")))?;
        let actual_digest = try_sha256(prosrc.trim().as_bytes())
            .map_err(|e| PgStoreError::WireProtocol(format!("hash catalog guard body: {e}")))?;
        if actual_digest != expected_digest {
            issues.push(
                "`munio.munio_guc_guard` body digest drifted from canonical definition".to_owned(),
            );
        }
        if public_exec {
            issues.push("PUBLIC holds forbidden EXECUTE on `munio.munio_guc_guard`".to_owned());
        }
        if resolver_exec {
            issues.push(
                "`munio_resolver` holds forbidden EXECUTE on `munio.munio_guc_guard`".to_owned(),
            );
        }
        if !tenant_exec_all || tenant_role_count != RuntimeRole::TENANT_RUNTIME_ROLES.len() {
            issues.push(
                "not all canonical tenant runtime roles hold EXECUTE on `munio.munio_guc_guard`"
                    .to_owned(),
            );
        }
    }

    // 8. Verify zero user triggers and zero table rewrite rules in schema `munio`.
    let trig_res = raw.query_simple(
        "SELECT c.relname::text, t.tgname::text \
         FROM pg_catalog.pg_trigger t \
         JOIN pg_catalog.pg_class c ON c.oid = t.tgrelid \
         JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace \
         WHERE n.nspname = 'munio' AND NOT t.tgisinternal",
    )?;
    for row in &trig_res.rows {
        let tbl = row.get_str(0)?;
        let tg = row.get_str(1)?;
        issues.push(format!("unexpected user trigger `{tg}` on `munio.{tbl}`"));
    }

    let rule_res = raw.query_simple(
        "SELECT c.relname::text, r.rulename::text \
         FROM pg_catalog.pg_rewrite r \
         JOIN pg_catalog.pg_class c ON c.oid = r.ev_class \
         JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace \
         WHERE n.nspname = 'munio' AND c.relkind IN ('r', 'p')",
    )?;
    for row in &rule_res.rows {
        let tbl = row.get_str(0)?;
        let rule = row.get_str(1)?;
        issues.push(format!(
            "unexpected table rewrite rule `{rule}` on `munio.{tbl}`"
        ));
    }

    if issues.is_empty() {
        Ok(())
    } else {
        Err(PgStoreError::CatalogVerificationFailed(issues))
    }
}

/// Shared test-only mock responder for all live catalog verification queries executed by
/// [`verify_installed_catalog_rls_posture`].
#[cfg(test)]
pub(crate) fn mock_canonical_catalog_query(sql: &str) -> Option<crate::wire::QueryResult> {
    if sql.contains("AS rls_posture_valid") {
        return Some(crate::wire::QueryResult {
            rows: vec![crate::wire::PgRow::new(vec![Some("t".to_owned())])],
            command_tag: "SELECT 1".to_owned(),
        });
    }
    if sql.contains("c.relrowsecurity, c.relforcerowsecurity") {
        let rows = CoreTable::ALL
            .iter()
            .map(|t| {
                crate::wire::PgRow::new(vec![
                    Some(t.as_str().to_owned()),
                    Some("t".to_owned()),
                    Some("t".to_owned()),
                ])
            })
            .collect();
        return Some(crate::wire::QueryResult {
            rows,
            command_tag: "SELECT".to_owned(),
        });
    }
    if sql.contains("FROM pg_catalog.pg_policy p") {
        let mut rows = Vec::new();
        for &table in CoreTable::ALL {
            for &role in RuntimeRole::TENANT_RUNTIME_ROLES {
                for (perm, prefix) in [("f", "rls_r"), ("t", "rls_p")] {
                    rows.push(crate::wire::PgRow::new(vec![
                        Some(table.as_str().to_owned()),
                        Some(format!("{prefix}_{}_{}", table.as_str(), role.as_str())),
                        Some(perm.to_owned()),
                        Some("*".to_owned()),
                        Some(role.as_str().to_owned()),
                        Some(RLS_RESTRICTIVE_TENANT_PREDICATE_PG_NORMALIZED.to_owned()),
                        Some(RLS_RESTRICTIVE_TENANT_PREDICATE_PG_NORMALIZED.to_owned()),
                    ]));
                }
            }
        }
        for (perm, name) in [
            ("f", "rls_r_tenants_munio_resolver"),
            ("t", "rls_p_tenants_munio_resolver"),
        ] {
            rows.push(crate::wire::PgRow::new(vec![
                Some(CoreTable::Tenants.as_str().to_owned()),
                Some(name.to_owned()),
                Some(perm.to_owned()),
                Some("r".to_owned()),
                Some(RuntimeRole::Resolver.as_str().to_owned()),
                Some(RLS_RESOLVER_TENANT_DISCOVERY_PREDICATE_PG_NORMALIZED.to_owned()),
                Some(String::new()),
            ]));
        }
        return Some(crate::wire::QueryResult {
            rows,
            command_tag: "SELECT".to_owned(),
        });
    }
    if sql.contains("c.relkind = 'v'") {
        return Some(crate::wire::QueryResult {
            rows: Vec::new(),
            command_tag: "SELECT 0".to_owned(),
        });
    }
    if sql.contains("AND p.prosecdef") {
        return Some(crate::wire::QueryResult {
            rows: Vec::new(),
            command_tag: "SELECT 0".to_owned(),
        });
    }
    if sql.contains("pg_catalog.has_table_privilege(") {
        let mut rows = Vec::new();
        for &table in CoreTable::ALL {
            for priv_name in [
                "SELECT",
                "INSERT",
                "UPDATE",
                "DELETE",
                "TRUNCATE",
                "REFERENCES",
                "TRIGGER",
            ] {
                rows.push(crate::wire::PgRow::new(vec![
                    Some(table.as_str().to_owned()),
                    Some("public".to_owned()),
                    Some(priv_name.to_owned()),
                    Some("f".to_owned()),
                    Some("f".to_owned()),
                ]));
                for &role in RuntimeRole::ALL {
                    let admitted = match priv_name {
                        "SELECT" => is_role_operation_admitted(role, table, RoleOperation::Select),
                        "INSERT" => is_role_operation_admitted(role, table, RoleOperation::Insert),
                        "UPDATE" => is_role_operation_admitted(role, table, RoleOperation::Update),
                        "DELETE" => is_role_operation_admitted(role, table, RoleOperation::Delete),
                        _ => false,
                    };
                    let has_col = admitted && matches!(priv_name, "SELECT" | "INSERT" | "UPDATE");
                    rows.push(crate::wire::PgRow::new(vec![
                        Some(table.as_str().to_owned()),
                        Some(role.as_str().to_owned()),
                        Some(priv_name.to_owned()),
                        Some(if admitted { "t" } else { "f" }.to_owned()),
                        Some(if has_col { "t" } else { "f" }.to_owned()),
                    ]));
                }
            }
        }
        return Some(crate::wire::QueryResult {
            rows,
            command_tag: "SELECT".to_owned(),
        });
    }
    if sql.contains("p.proname = 'munio_guc_guard'") {
        return Some(crate::wire::QueryResult {
            rows: vec![crate::wire::PgRow::new(vec![
                Some("text, text, bigint, text, text".to_owned()),
                Some("boolean".to_owned()),
                Some("f".to_owned()),
                Some("plpgsql".to_owned()),
                Some("search_path=pg_catalog, pg_temp".to_owned()),
                Some(MIGRATOR_ROLE_NAME.to_owned()),
                Some(render_guc_guard_body_sql()),
                Some("f".to_owned()),
                Some("f".to_owned()),
                Some("t".to_owned()),
                Some(RuntimeRole::TENANT_RUNTIME_ROLES.len().to_string()),
            ])],
            command_tag: "SELECT 1".to_owned(),
        });
    }
    if sql.contains("FROM pg_catalog.pg_trigger t") || sql.contains("FROM pg_catalog.pg_rewrite r")
    {
        return Some(crate::wire::QueryResult {
            rows: Vec::new(),
            command_tag: "SELECT 0".to_owned(),
        });
    }
    None
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    /// Proves that the 8-input boolean table RLS posture combinator [`table_rls_posture_core`]
    /// requires all eight table-level RLS invariants simultaneously (SQL lexing and statement
    /// extraction in `validate_schema_admission` are verified separately by unit and integration
    /// tests).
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
        assert_eq!(schema.tenant_ddls().len(), 56);
        assert_eq!(schema.resolver_ddl().table(), "tenants");
        assert!(schema.full_ddl().contains("munio_guc_guard"));
        assert!(schema.full_ddl().contains("munio-guc-guard-v1:"));
        assert!(schema.full_ddl().contains("ERRCODE = 'MU001'"));
        assert!(
            schema
                .full_ddl()
                .contains("CREATE TABLE \"munio\".\"trust_floor_heads\"")
        );
        assert!(
            schema
                .full_ddl()
                .contains("CREATE TABLE \"munio\".\"receipt_sequences\"")
        );
        assert!(schema.full_ddl().contains("UNIQUE (tenant_id, seq)"));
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
        let all_templates: Vec<&str> = QueryTemplate::ALL
            .iter()
            .map(|t| t.sql())
            .chain(InternalQueryTemplate::ALL.iter().map(|t| t.sql()))
            .collect();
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
        let tables: Vec<&str> = CoreTable::ALL.iter().map(|t| t.as_str()).collect();
        let roles = RuntimeRole::TENANT_RUNTIME_ROLES.to_vec();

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

        // 7. Unadmitted SECURITY DEFINER function, admitted clean function (pinned search_path =
        //    pg_catalog, pg_temp), missing/incomplete search_path, overload mismatch, & admitted
        //    functions calling set_config / SET LOCAL / SET SESSION / SET munio.* / RESET /
        //    EXECUTE across dollar-tagged, single-quoted, and E'...' bodies.
        let good_sd = format!(
            "{base}\nCREATE FUNCTION \"munio\".\"clean_fn\"() RETURNS integer LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$ BEGIN RETURN 1; END; $$;\n"
        );
        validate_schema_admission(&good_sd, &tables, &roles, &["munio.clean_fn()"], &[])?;

        // Overload with different argument list MUST be rejected when only munio.clean_fn() is admitted.
        let overload_sd = format!(
            "{base}\nCREATE FUNCTION \"munio\".\"clean_fn\"(x integer) RETURNS integer LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$ BEGIN RETURN x; END; $$;\n"
        );
        assert!(matches!(
            validate_schema_admission(&overload_sd, &tables, &roles, &["munio.clean_fn()"], &[]),
            Err(PgStoreError::SchemaAdmissionFailed(ref v))
                if v.contains(&SchemaAdmissionViolation::UnadmittedSecurityDefiner(
                    "munio.clean_fn(integer)".to_owned()
                ))
        ));

        let missing_search_path_sd = format!(
            "{base}\nCREATE FUNCTION \"munio\".\"clean_fn\"() RETURNS integer LANGUAGE plpgsql SECURITY DEFINER AS $$ BEGIN RETURN 1; END; $$;\n"
        );
        assert!(matches!(
            validate_schema_admission(
                &missing_search_path_sd,
                &tables,
                &roles,
                &["munio.clean_fn()"],
                &[],
            ),
            Err(PgStoreError::SchemaAdmissionFailed(ref v))
                if v.contains(&SchemaAdmissionViolation::AdmittedFunctionMissingPinnedSearchPath(
                    "munio.clean_fn()".to_owned()
                ))
        ));

        // search_path = pg_catalog alone (without pg_temp) is rejected.
        let partial_search_path_sd = format!(
            "{base}\nCREATE FUNCTION \"munio\".\"clean_fn\"() RETURNS integer LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$ BEGIN RETURN 1; END; $$;\n"
        );
        assert!(matches!(
            validate_schema_admission(
                &partial_search_path_sd,
                &tables,
                &roles,
                &["munio.clean_fn()"],
                &[],
            ),
            Err(PgStoreError::SchemaAdmissionFailed(ref v))
                if v.contains(&SchemaAdmissionViolation::AdmittedFunctionMissingPinnedSearchPath(
                    "munio.clean_fn()".to_owned()
                ))
        ));

        let bad_sd = format!(
            "{base}\nCREATE FUNCTION \"munio\".\"evil_fn\"() RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$ BEGIN PERFORM set_config('munio.tenant_id', 'x', true); END; $$;\n"
        );
        assert!(matches!(
            validate_schema_admission(&bad_sd, &tables, &roles, &[], &[]),
            Err(PgStoreError::SchemaAdmissionFailed(ref v))
                if v.contains(&SchemaAdmissionViolation::UnadmittedSecurityDefiner(
                    "munio.evil_fn()".to_owned()
                ))
        ));
        assert!(matches!(
            validate_schema_admission(&bad_sd, &tables, &roles, &["munio.evil_fn()"], &[]),
            Err(PgStoreError::SchemaAdmissionFailed(ref v))
                if v.contains(&SchemaAdmissionViolation::AdmittedFunctionMutatesGucOrExecutesDynamicSql(
                    "munio.evil_fn()".to_owned()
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
            let sig = format!("munio.{fn_name}()");
            let sql = format!(
                "{base}\nCREATE FUNCTION \"munio\".\"{fn_name}\"() RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp {body_decl};\n"
            );
            assert!(
                matches!(
                    validate_schema_admission(&sql, &tables, &roles, &[sig.as_str()], &[]),
                    Err(PgStoreError::SchemaAdmissionFailed(ref v))
                        if v.contains(
                            &SchemaAdmissionViolation::AdmittedFunctionMutatesGucOrExecutesDynamicSql(
                                sig.clone()
                            )
                        )
                ),
                "expected AdmittedFunctionMutatesGucOrExecutesDynamicSql for `{sig}`"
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
        // Under the strict positive DDL allowlist, policies targeting foreign schemas,
        // unprotected tables, or unqualified protected tables MUST be rejected.
        for forbidden_pol in [
            "DROP POLICY p_ext ON other_schema.tenants;",
            "DROP POLICY p_unp ON munio.unprotected_scratch;",
            "ALTER POLICY p_ext ON other_schema.tenants USING (true);",
            "CREATE POLICY p_ext ON other_schema.tenants TO PUBLIC USING (true);",
            "CREATE POLICY p_unqual ON tenants AS PERMISSIVE FOR ALL TO munio_app USING (true) WITH CHECK (true);",
        ] {
            let sql = format!("{base}\n{forbidden_pol}\n");
            assert!(
                matches!(
                    validate_schema_admission(&sql, &tables, &roles, &[], &[]),
                    Err(PgStoreError::SchemaAdmissionFailed(_))
                ),
                "expected fail-closed rejection for `{forbidden_pol}`"
            );
        }

        // Strict GRANT/REVOKE enforcement against the role-privilege matrix and unqualified/
        // non-allowlisted DDL rejection (DO, SET search_path, CREATE TRIGGER, CREATE RULE).
        for forbidden_stmt in [
            "GRANT SELECT ON TABLE \"munio\".\"tenants\" TO PUBLIC;",
            "GRANT ALL ON TABLE \"munio\".\"tenants\" TO \"munio_app\";",
            "GRANT DELETE ON TABLE \"munio\".\"trust_floor_versions\" TO \"munio_app\";",
            "GRANT SELECT ON TABLE \"munio\".\"tenants\" TO \"munio_app\" WITH GRANT OPTION;",
            "GRANT \"munio_app\" TO \"munio_resolver\";",
            "GRANT SELECT ON ALL TABLES IN SCHEMA \"munio\" TO \"munio_app\";",
            "GRANT SELECT ON TABLE tenants TO \"munio_app\";",
            "ALTER TABLE tenants DISABLE ROW LEVEL SECURITY;",
            "SET search_path = public;",
            "DO $$ BEGIN PERFORM 1; END; $$;",
            "CREATE RULE r_bypass AS ON SELECT TO \"munio\".\"tenants\" DO INSTEAD NOTHING;",
            "CREATE TRIGGER t_bypass BEFORE INSERT ON \"munio\".\"tenants\" EXECUTE FUNCTION \"munio\".\"munio_guc_guard\"();",
            "CREATE FUNCTION \"public\".\"sneaky\"() RETURNS void LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$ SELECT 1; $$;",
            "ALTER FUNCTION \"munio\".\"munio_guc_guard\"(TEXT, TEXT, BIGINT, TEXT, TEXT) OWNER TO \"munio_app\";",
            "ALTER FUNCTION \"munio\".\"munio_guc_guard\"(TEXT, TEXT, BIGINT, TEXT, TEXT) SET SCHEMA public;",
        ] {
            let sql = format!("{base}\n{forbidden_stmt}\n");
            assert!(
                matches!(
                    validate_schema_admission(&sql, &tables, &roles, &[], &[]),
                    Err(PgStoreError::SchemaAdmissionFailed(_))
                ),
                "expected fail-closed rejection for `{forbidden_stmt}`"
            );
        }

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
                    "munio.munio_guc_guard(text, text, bigint, text, text)".to_owned()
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

        // PG-19 lexical edge cases: identifier `$` continuation (`foo$$bar$$`), numeric-followed
        // dollar string (`123$$bar$$`), Unicode-escaped identifiers/strings (`U&"..."`/`UESCAPE`),
        // surrogate pairs, NUL rejection, and `\x0B`/`\x0C` whitespace.
        let id_dollar = lex_sql_script("SELECT foo$$bar$$;\x0B\x0CSELECT 123$$bar$$;")
            .map_err(PgStoreError::WireProtocol)?;
        assert_eq!(id_dollar.len(), 2);
        assert_eq!(
            id_dollar[0],
            vec![
                SqlToken::Word("SELECT".to_owned()),
                SqlToken::Word("foo$$bar$$".to_owned()),
            ]
        );
        assert_eq!(
            id_dollar[1],
            vec![
                SqlToken::Word("SELECT".to_owned()),
                SqlToken::Word("123".to_owned()),
                SqlToken::DollarString("bar".to_owned()),
            ]
        );
        let uesc = lex_sql_script(
            r#"SELECT U&"t\0065nants", U&"t!0065nants" UESCAPE '!', U&'a\+01F680\D83D\DE80';"#,
        )
        .map_err(PgStoreError::WireProtocol)?;
        assert_eq!(uesc.len(), 1);
        assert_eq!(uesc[0][1], SqlToken::QuotedIdent("tenants".to_owned()));
        assert_eq!(uesc[0][3], SqlToken::QuotedIdent("tenants".to_owned()));
        assert_eq!(
            uesc[0][5],
            SqlToken::StringLit("a\u{1F680}\u{1F680}".to_owned())
        );
        for bad_u in [
            r#"SELECT U&"bad\0000";"#,
            r#"SELECT U&"bad\D83D";"#,
            r#"SELECT U&"bad\DE80";"#,
            r#"SELECT U&"bad\D83D\0041";"#,
            r#"SELECT U&"bad\0065" UESCAPE 'a';"#,
            r#"SELECT U&"bad\0065" UESCAPE '!!';"#,
            r#"SELECT U&"unterminated"#,
        ] {
            assert!(
                lex_sql_script(bad_u).is_err(),
                "expected lexer error for `{bad_u}`"
            );
        }

        assert!(proconfig_pins_pg_catalog_pg_temp_search_path(
            "search_path=pg_catalog, pg_temp"
        ));
        assert!(proconfig_pins_pg_catalog_pg_temp_search_path(
            "work_mem=4MB\nsearch_path=\"pg_catalog\", \"pg_temp\""
        ));
        assert!(!proconfig_pins_pg_catalog_pg_temp_search_path(
            "search_path=pg_catalog"
        ));
        assert!(!proconfig_pins_pg_catalog_pg_temp_search_path(
            "search_path=pg_catalog, public"
        ));
        assert!(!proconfig_pins_pg_catalog_pg_temp_search_path(
            "search_path=pg_catalog, pg_temp\nsearch_path=public"
        ));
        assert!(!proconfig_pins_pg_catalog_pg_temp_search_path(""));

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
        tx_status: PgTransactionStatus,
        responses: Vec<Result<crate::wire::QueryResult, PgStoreError>>,
    }

    impl CatalogStubConn {
        fn with_role_and_responses(
            role: RuntimeRole,
            extra: Vec<Result<crate::wire::QueryResult, PgStoreError>>,
        ) -> Result<VerifiedRoleConnection<Self>, PgStoreError> {
            let role_name = role.as_str().to_owned();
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
                        Some(role_name.clone()),
                        Some(role_name.clone()),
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
                    rows: vec![crate::wire::PgRow::new(vec![Some(role_name)])],
                    command_tag: "SELECT 1".to_owned(),
                }),
                Ok(crate::wire::QueryResult {
                    rows: vec![crate::wire::PgRow::new(vec![Some("0".to_owned())])],
                    command_tag: "SELECT 1".to_owned(),
                }),
            ];
            responses.extend(extra);
            VerifiedRoleConnection::establish(
                Self {
                    health: crate::wire::ConnectionHealth::Healthy,
                    tx_status: PgTransactionStatus::Idle,
                    responses,
                },
                role,
            )
        }

        fn with_catalog_responses(
            catalog: Vec<Result<crate::wire::QueryResult, PgStoreError>>,
        ) -> Result<VerifiedRoleConnection<Self>, PgStoreError> {
            Self::with_role_and_responses(RuntimeRole::App, catalog)
        }

        fn with_migrator_responses(
            extra: Vec<Result<crate::wire::QueryResult, PgStoreError>>,
        ) -> Result<VerifiedMigratorConnection<Self>, PgStoreError> {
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
                        Some(MIGRATOR_ROLE_NAME.to_owned()),
                        Some(MIGRATOR_ROLE_NAME.to_owned()),
                        Some("f".to_owned()),
                        Some("f".to_owned()),
                        Some("f".to_owned()),
                        Some("f".to_owned()),
                        Some("f".to_owned()),
                    ])],
                    command_tag: "SELECT 1".to_owned(),
                }),
                Ok(crate::wire::QueryResult {
                    rows: vec![crate::wire::PgRow::new(vec![Some(
                        MIGRATOR_ROLE_NAME.to_owned(),
                    )])],
                    command_tag: "SELECT 1".to_owned(),
                }),
            ];
            responses.extend(extra);
            VerifiedMigratorConnection::establish(Self {
                health: crate::wire::ConnectionHealth::Healthy,
                tx_status: PgTransactionStatus::Idle,
                responses,
            })
        }
    }

    impl crate::wire::PgConnection for CatalogStubConn {
        fn health(&self) -> crate::wire::ConnectionHealth {
            self.health
        }

        fn transaction_status(&self) -> PgTransactionStatus {
            self.tx_status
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
        assert!(pg_decompiled_resolver_predicate_is_canonical(
            RLS_RESOLVER_TENANT_DISCOVERY_PREDICATE_PG_NORMALIZED
        ));
        assert!(!pg_decompiled_resolver_predicate_is_canonical("true"));

        let canonical_priv_rows = |tables: &[CoreTable]| -> crate::wire::QueryResult {
            let mut rows = Vec::new();
            for &table in tables {
                for priv_name in [
                    "SELECT",
                    "INSERT",
                    "UPDATE",
                    "DELETE",
                    "TRUNCATE",
                    "REFERENCES",
                    "TRIGGER",
                ] {
                    rows.push(crate::wire::PgRow::new(vec![
                        Some(table.as_str().to_owned()),
                        Some("public".to_owned()),
                        Some(priv_name.to_owned()),
                        Some("f".to_owned()),
                        Some("f".to_owned()),
                    ]));
                    for &role in RuntimeRole::ALL {
                        let admitted = match priv_name {
                            "SELECT" => {
                                is_role_operation_admitted(role, table, RoleOperation::Select)
                            }
                            "INSERT" => {
                                is_role_operation_admitted(role, table, RoleOperation::Insert)
                            }
                            "UPDATE" => {
                                is_role_operation_admitted(role, table, RoleOperation::Update)
                            }
                            "DELETE" => {
                                is_role_operation_admitted(role, table, RoleOperation::Delete)
                            }
                            _ => false,
                        };
                        let has_col =
                            admitted && matches!(priv_name, "SELECT" | "INSERT" | "UPDATE");
                        rows.push(crate::wire::PgRow::new(vec![
                            Some(table.as_str().to_owned()),
                            Some(role.as_str().to_owned()),
                            Some(priv_name.to_owned()),
                            Some(if admitted { "t" } else { "f" }.to_owned()),
                            Some(if has_col { "t" } else { "f" }.to_owned()),
                        ]));
                    }
                }
            }
            crate::wire::QueryResult {
                rows,
                command_tag: "SELECT".to_owned(),
            }
        };
        let canonical_guard_res = || crate::wire::QueryResult {
            rows: vec![crate::wire::PgRow::new(vec![
                Some("text, text, bigint, text, text".to_owned()),
                Some("boolean".to_owned()),
                Some("f".to_owned()),
                Some("plpgsql".to_owned()),
                Some("search_path=pg_catalog, pg_temp".to_owned()),
                Some(MIGRATOR_ROLE_NAME.to_owned()),
                Some(render_guc_guard_body_sql()),
                Some("f".to_owned()),
                Some("f".to_owned()),
                Some("t".to_owned()),
                Some(RuntimeRole::TENANT_RUNTIME_ROLES.len().to_string()),
            ])],
            command_tag: "SELECT 1".to_owned(),
        };

        // 1. Happy path via internal target-scoped helper: protected tables enabled+forced,
        // restrictive+permissive canonical policies (tenant + resolver), unprotected table skipped,
        // security_invoker views (true/on/1), admitted SECURITY DEFINER fn, canonical privileges,
        // canonical munio_guc_guard, and zero triggers/rules.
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
                        Some("tenants".to_owned()),
                        Some("rls_r_tenants_munio_resolver".to_owned()),
                        Some("f".to_owned()),
                        Some("r".to_owned()),
                        Some("munio_resolver".to_owned()),
                        Some(RLS_RESOLVER_TENANT_DISCOVERY_PREDICATE_PG_NORMALIZED.to_owned()),
                        Some(String::new()),
                    ]),
                    crate::wire::PgRow::new(vec![
                        Some("tenants".to_owned()),
                        Some("rls_p_tenants_munio_resolver".to_owned()),
                        Some("t".to_owned()),
                        Some("r".to_owned()),
                        Some("munio_resolver".to_owned()),
                        Some(RLS_RESOLVER_TENANT_DISCOVERY_PREDICATE_PG_NORMALIZED.to_owned()),
                        Some(String::new()),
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
                command_tag: "SELECT 7".to_owned(),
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
                    Some("munio".to_owned()),
                    Some("munio_resolve_tenant_context".to_owned()),
                    Some(String::new()),
                    Some("BEGIN RETURN 1; END;".to_owned()),
                    Some("search_path=pg_catalog, pg_temp".to_owned()),
                ])],
                command_tag: "SELECT 1".to_owned(),
            }),
            // Check 5: TenantRlsDdl posture (tenants, audit_events) + Check 5b: ResolverRlsDdl
            Ok(crate::wire::QueryResult {
                rows: vec![crate::wire::PgRow::new(vec![Some("t".to_owned())])],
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
            // Check 6: privileges
            Ok(canonical_priv_rows(&[CoreTable::Tenants])),
            // Check 7: munio_guc_guard
            Ok(canonical_guard_res()),
            // Check 8: triggers & rewrite rules
            Ok(crate::wire::QueryResult::default()),
            Ok(crate::wire::QueryResult::default()),
        ])?;
        verify_installed_catalog_with_targets(
            &mut healthy,
            &["tenants", "audit_events"],
            &[RuntimeRole::App],
            &["munio.munio_resolve_tenant_context()"],
        )?;
        assert_eq!(healthy.role(), RuntimeRole::App);
        assert_eq!(healthy.health(), crate::wire::ConnectionHealth::Healthy);

        // Non-idle connection MUST be rejected and poisoned by verify_installed_catalog_rls_posture.
        let mut non_idle = CatalogStubConn::with_catalog_responses(vec![])?;
        non_idle.conn_mut().tx_status = PgTransactionStatus::InTransaction;
        assert!(matches!(
            verify_installed_catalog_rls_posture(&mut non_idle),
            Err(PgStoreError::WireProtocol(_))
        ));
        assert_eq!(non_idle.health(), crate::wire::ConnectionHealth::Poisoned);

        // VerifiedMigratorConnection rejects wrong role / superuser / BYPASSRLS / extra membership,
        // and install_admitted_schema enforces Idle state, static admission, and atomic BEGIN/DDL/COMMIT.
        let wrong_role_raw = CatalogStubConn {
            health: crate::wire::ConnectionHealth::Healthy,
            tx_status: PgTransactionStatus::Idle,
            responses: vec![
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
                    ])],
                    command_tag: "SELECT 1".to_owned(),
                }),
            ],
        };
        assert!(matches!(
            VerifiedMigratorConnection::establish(wrong_role_raw),
            Err(PgStoreError::AuthenticationFailed(_))
        ));

        let mut mig_non_idle = CatalogStubConn::with_migrator_responses(vec![])?;
        assert_eq!(mig_non_idle.backend_pid(), 700);
        assert!(mig_non_idle.server_version().is_some());
        assert_eq!(mig_non_idle.connection().backend_pid(), 700);
        mig_non_idle.conn_mut().tx_status = PgTransactionStatus::InTransaction;
        assert!(matches!(
            install_admitted_schema(&mut mig_non_idle),
            Err(PgStoreError::WireProtocol(_))
        ));
        assert_eq!(
            mig_non_idle.health(),
            crate::wire::ConnectionHealth::Poisoned
        );
        let _unwrapped = mig_non_idle.into_inner();

        let mut mig_ok = CatalogStubConn::with_migrator_responses(vec![
            Ok(crate::wire::QueryResult {
                rows: Vec::new(),
                command_tag: "BEGIN".to_owned(),
            }),
            Ok(crate::wire::QueryResult::default()),
            Ok(crate::wire::QueryResult {
                rows: Vec::new(),
                command_tag: "COMMIT".to_owned(),
            }),
        ])?;
        let installed = install_admitted_schema(&mut mig_ok)?;
        assert_eq!(installed.tenant_ddls().len(), 56);
        assert_eq!(mig_ok.health(), crate::wire::ConnectionHealth::Healthy);

        let mut mig_fail = CatalogStubConn::with_migrator_responses(vec![
            Ok(crate::wire::QueryResult {
                rows: Vec::new(),
                command_tag: "BEGIN".to_owned(),
            }),
            Err(PgStoreError::TransportIo("ddl fail".to_owned())),
            Ok(crate::wire::QueryResult {
                rows: Vec::new(),
                command_tag: "ROLLBACK".to_owned(),
            }),
        ])?;
        assert!(matches!(
            install_admitted_schema(&mut mig_fail),
            Err(PgStoreError::TransportIo(_))
        ));
        assert_eq!(mig_fail.health(), crate::wire::ConnectionHealth::Poisoned);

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
                    crate::wire::PgRow::new(vec![
                        Some("durable_receipts".to_owned()),
                        Some("rogue_resolver_tbl".to_owned()),
                        Some("t".to_owned()),
                        Some("r".to_owned()),
                        Some("munio_resolver".to_owned()),
                        Some("true".to_owned()),
                        Some(String::new()),
                    ]),
                    crate::wire::PgRow::new(vec![
                        Some("tenants".to_owned()),
                        Some("rogue_resolver_cmd".to_owned()),
                        Some("t".to_owned()),
                        Some("*".to_owned()),
                        Some("munio_resolver".to_owned()),
                        Some(RLS_RESOLVER_TENANT_DISCOVERY_PREDICATE_PG_NORMALIZED.to_owned()),
                        Some(String::new()),
                    ]),
                    crate::wire::PgRow::new(vec![
                        Some("tenants".to_owned()),
                        Some("rogue_resolver_wc".to_owned()),
                        Some("t".to_owned()),
                        Some("r".to_owned()),
                        Some("munio_resolver".to_owned()),
                        Some(RLS_RESOLVER_TENANT_DISCOVERY_PREDICATE_PG_NORMALIZED.to_owned()),
                        Some("true".to_owned()),
                    ]),
                    crate::wire::PgRow::new(vec![
                        Some("tenants".to_owned()),
                        Some("rogue_resolver_pred".to_owned()),
                        Some("t".to_owned()),
                        Some("r".to_owned()),
                        Some("munio_resolver".to_owned()),
                        Some("true".to_owned()),
                        Some(String::new()),
                    ]),
                ],
                command_tag: "SELECT 9".to_owned(),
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
                        Some("public".to_owned()),
                        Some("rogue_definer".to_owned()),
                        Some(String::new()),
                        Some("BEGIN RETURN 1; END;".to_owned()),
                        Some("search_path=pg_catalog, pg_temp".to_owned()),
                    ]),
                    crate::wire::PgRow::new(vec![
                        Some("munio".to_owned()),
                        Some("munio_resolve_tenant_context".to_owned()),
                        Some("integer".to_owned()),
                        Some("BEGIN RETURN 1; END;".to_owned()),
                        Some("search_path=pg_catalog, pg_temp".to_owned()),
                    ]),
                    crate::wire::PgRow::new(vec![
                        Some("munio".to_owned()),
                        Some("munio_resolve_tenant_context".to_owned()),
                        Some(String::new()),
                        Some(
                            "BEGIN PERFORM set_config('munio.tenant_id', 'x', true); END;"
                                .to_owned(),
                        ),
                        Some("search_path=pg_catalog, public".to_owned()),
                    ]),
                ],
                command_tag: "SELECT 3".to_owned(),
            }),
            // Check 5: TenantRlsDdl posture (tenants, audit_events) + Check 5b: ResolverRlsDdl
            Ok(crate::wire::QueryResult {
                rows: vec![crate::wire::PgRow::new(vec![Some("f".to_owned())])],
                command_tag: "SELECT 1".to_owned(),
            }),
            Ok(crate::wire::QueryResult {
                rows: vec![crate::wire::PgRow::new(vec![Some("f".to_owned())])],
                command_tag: "SELECT 1".to_owned(),
            }),
            Ok(crate::wire::QueryResult {
                rows: vec![crate::wire::PgRow::new(vec![Some("f".to_owned())])],
                command_tag: "SELECT 1".to_owned(),
            }),
            // Check 6: excess PUBLIC, forbidden TRUNCATE, unadmitted DELETE, missing SELECT, unknown priv
            Ok(crate::wire::QueryResult {
                rows: vec![
                    crate::wire::PgRow::new(vec![
                        Some("tenants".to_owned()),
                        Some("public".to_owned()),
                        Some("SELECT".to_owned()),
                        Some("t".to_owned()),
                        Some("f".to_owned()),
                    ]),
                    crate::wire::PgRow::new(vec![
                        Some("tenants".to_owned()),
                        Some("munio_app".to_owned()),
                        Some("TRUNCATE".to_owned()),
                        Some("t".to_owned()),
                        Some("f".to_owned()),
                    ]),
                    crate::wire::PgRow::new(vec![
                        Some("tenants".to_owned()),
                        Some("munio_resolver".to_owned()),
                        Some("DELETE".to_owned()),
                        Some("f".to_owned()),
                        Some("t".to_owned()),
                    ]),
                    crate::wire::PgRow::new(vec![
                        Some("tenants".to_owned()),
                        Some("munio_app".to_owned()),
                        Some("SELECT".to_owned()),
                        Some("f".to_owned()),
                        Some("f".to_owned()),
                    ]),
                    crate::wire::PgRow::new(vec![
                        Some("tenants".to_owned()),
                        Some("munio_app".to_owned()),
                        Some("MAINTAIN".to_owned()),
                        Some("t".to_owned()),
                        Some("f".to_owned()),
                    ]),
                ],
                command_tag: "SELECT 5".to_owned(),
            }),
            // Check 7: tampered munio_guc_guard
            Ok(crate::wire::QueryResult {
                rows: vec![crate::wire::PgRow::new(vec![
                    Some("text".to_owned()),
                    Some("void".to_owned()),
                    Some("t".to_owned()),
                    Some("sql".to_owned()),
                    Some("search_path=public".to_owned()),
                    Some("munio_app".to_owned()),
                    Some("BEGIN RETURN TRUE; END;".to_owned()),
                    Some("t".to_owned()),
                    Some("t".to_owned()),
                    Some("f".to_owned()),
                    Some("2".to_owned()),
                ])],
                command_tag: "SELECT 1".to_owned(),
            }),
            // Check 8: rogue trigger & rogue rewrite rule
            Ok(crate::wire::QueryResult {
                rows: vec![crate::wire::PgRow::new(vec![
                    Some("tenants".to_owned()),
                    Some("evil_trig".to_owned()),
                ])],
                command_tag: "SELECT 1".to_owned(),
            }),
            Ok(crate::wire::QueryResult {
                rows: vec![crate::wire::PgRow::new(vec![
                    Some("tenants".to_owned()),
                    Some("evil_rule".to_owned()),
                ])],
                command_tag: "SELECT 1".to_owned(),
            }),
        ])?;
        let err = verify_installed_catalog_with_targets(
            &mut drifted,
            &["tenants", "audit_events"],
            &[RuntimeRole::App],
            &["munio.munio_resolve_tenant_context()"],
        );
        let Err(PgStoreError::CatalogVerificationFailed(issues)) = err else {
            return Err(PgStoreError::WireProtocol(
                "expected CatalogVerificationFailed".to_owned(),
            ));
        };
        assert_eq!(drifted.health(), crate::wire::ConnectionHealth::Poisoned);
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
            "grants `munio_resolver` access on non-tenants table `munio.durable_receipts`",
            "resolver policy `rogue_resolver_cmd` on `munio.tenants` has polcmd `*` instead of `r`",
            "resolver policy `rogue_resolver_wc` on `munio.tenants` has unexpected WITH CHECK",
            "resolver policy `rogue_resolver_pred` on `munio.tenants` drifted from canonical resolver predicate",
            "table `munio.tenants` missing restrictive policy for `munio_resolver`",
            "table `munio.tenants` missing permissive policy for `munio_resolver`",
            "lacks security_invoker=true",
            "unadmitted SECURITY DEFINER function `public.rogue_definer()`",
            "unadmitted SECURITY DEFINER function `munio.munio_resolve_tenant_context(integer)`",
            "lacks pinned search_path=pg_catalog, pg_temp",
            "body mutates GUC or executes dynamic SQL",
            "canonical RLS posture check failed for `munio.tenants` role `munio_app`",
            "canonical resolver RLS posture check failed for `munio.tenants` role `munio_resolver`",
            "PUBLIC holds forbidden privilege `SELECT` on `munio.tenants`",
            "role `munio_app` holds forbidden privilege `TRUNCATE` on `munio.tenants`",
            "role `munio_resolver` holds unadmitted privilege `DELETE` on `munio.tenants`",
            "role `munio_app` missing admitted privilege `SELECT` on `munio.tenants`",
            "unexpected privilege `MAINTAIN` reported for `munio_app` on `munio.tenants`",
            "missing privilege verification row",
            "`munio.munio_guc_guard` has unexpected argument signature `text`",
            "`munio.munio_guc_guard` has unexpected return type `void`",
            "`munio.munio_guc_guard` must be SECURITY INVOKER",
            "`munio.munio_guc_guard` has unexpected language `sql`",
            "`munio.munio_guc_guard` lacks pinned search_path=pg_catalog, pg_temp",
            "`munio.munio_guc_guard` owner `munio_app` does not match `munio_migrator`",
            "`munio.munio_guc_guard` body digest drifted from canonical definition",
            "PUBLIC holds forbidden EXECUTE on `munio.munio_guc_guard`",
            "`munio_resolver` holds forbidden EXECUTE on `munio.munio_guc_guard`",
            "not all canonical tenant runtime roles hold EXECUTE on `munio.munio_guc_guard`",
            "unexpected user trigger `evil_trig` on `munio.tenants`",
            "unexpected table rewrite rule `evil_rule` on `munio.tenants`",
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

        // Unlexable prosrc in catalog verification + missing munio_guc_guard must fail closed.
        let mut bad_prosrc = CatalogStubConn::with_catalog_responses(vec![
            Ok(crate::wire::QueryResult::default()),
            Ok(crate::wire::QueryResult::default()),
            Ok(crate::wire::QueryResult::default()),
            Ok(crate::wire::QueryResult {
                rows: vec![crate::wire::PgRow::new(vec![
                    Some("munio".to_owned()),
                    Some("munio_resolve_tenant_context".to_owned()),
                    Some(String::new()),
                    Some("BEGIN SELECT 'unterminated".to_owned()),
                    Some("search_path=pg_catalog, pg_temp".to_owned()),
                ])],
                command_tag: "SELECT 1".to_owned(),
            }),
            Ok(crate::wire::QueryResult::default()),
            Ok(crate::wire::QueryResult::default()),
            Ok(crate::wire::QueryResult::default()),
            Ok(crate::wire::QueryResult::default()),
        ])?;
        let bad_prosrc_err = verify_installed_catalog_with_targets(
            &mut bad_prosrc,
            &[],
            &[],
            &["munio.munio_resolve_tenant_context()"],
        );
        assert!(matches!(
            bad_prosrc_err,
            Err(PgStoreError::CatalogVerificationFailed(ref issues))
                if issues.iter().any(|i| i.contains("body mutates GUC or executes dynamic SQL"))
                    && issues.iter().any(|i| i.contains("expected exactly 1 `munio.munio_guc_guard`"))
        ));

        // Check 7 single-defect isolation: either `!tenant_exec_all` alone OR wrong
        // `tenant_role_count` alone must trigger the missing-EXECUTE issue.
        for (tenant_exec_all, tenant_role_count) in [
            (
                "f".to_owned(),
                RuntimeRole::TENANT_RUNTIME_ROLES.len().to_string(),
            ),
            ("t".to_owned(), "2".to_owned()),
        ] {
            let single_defect_guard = crate::wire::QueryResult {
                rows: vec![crate::wire::PgRow::new(vec![
                    Some("text, text, bigint, text, text".to_owned()),
                    Some("boolean".to_owned()),
                    Some("f".to_owned()),
                    Some("plpgsql".to_owned()),
                    Some("search_path=pg_catalog, pg_temp".to_owned()),
                    Some(MIGRATOR_ROLE_NAME.to_owned()),
                    Some(render_guc_guard_body_sql()),
                    Some("f".to_owned()),
                    Some("f".to_owned()),
                    Some(tenant_exec_all),
                    Some(tenant_role_count),
                ])],
                command_tag: "SELECT 1".to_owned(),
            };
            let mut single_defect_conn = CatalogStubConn::with_catalog_responses(vec![
                Ok(crate::wire::QueryResult::default()),
                Ok(crate::wire::QueryResult::default()),
                Ok(crate::wire::QueryResult::default()),
                Ok(crate::wire::QueryResult::default()),
                Ok(crate::wire::QueryResult::default()),
                Ok(single_defect_guard),
                Ok(crate::wire::QueryResult::default()),
                Ok(crate::wire::QueryResult::default()),
            ])?;
            let single_defect_err =
                verify_installed_catalog_with_targets(&mut single_defect_conn, &[], &[], &[]);
            assert!(matches!(
                single_defect_err,
                Err(PgStoreError::CatalogVerificationFailed(ref issues))
                    if issues.iter().any(|i| {
                        i.contains(
                            "not all canonical tenant runtime roles hold EXECUTE on `munio.munio_guc_guard`",
                        )
                    })
            ));
        }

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
        assert!(!proconfig_pins_pg_catalog_pg_temp_search_path(
            "no_equals_entry"
        ));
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
        assert!(header_pins_pg_catalog_pg_temp_search_path(&lex1(
            "SET search_path = pg_catalog, pg_temp"
        )?));
        assert!(header_pins_pg_catalog_pg_temp_search_path(&lex1(
            "SET search_path TO pg_catalog, pg_temp"
        )?));
        assert!(!header_pins_pg_catalog_pg_temp_search_path(&lex1(
            "SET search_path = pg_catalog"
        )?));
        assert!(!header_pins_pg_catalog_pg_temp_search_path(&lex1(
            "SET work_mem = pg_catalog, pg_temp"
        )?));
        assert!(!header_pins_pg_catalog_pg_temp_search_path(&lex1(
            "SET search_path FROM CURRENT"
        )?));
        assert!(!header_pins_pg_catalog_pg_temp_search_path(&lex1(
            "SET search_path = pg_catalog, pg_temp RESET search_path"
        )?));
        assert!(!header_pins_pg_catalog_pg_temp_search_path(&lex1(
            "SET search_path = pg_catalog, pg_temp SET search_path = public"
        )?));
        assert!(!header_pins_pg_catalog_pg_temp_search_path(&lex1(
            "SET search_path = pg_catalog, public"
        )?));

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

        // Positive admission script exercising CREATE UNIQUE INDEX, CREATE TABLE munio.aux_table,
        // ALTER TABLE munio.aux_table ENABLE RLS, CREATE OR REPLACE VIEW WITH (security_invoker =
        // true), ALTER VIEW SET (security_invoker = true), and ALTER FUNCTION on admitted SECURITY
        // DEFINER with pinned search_path = pg_catalog, pg_temp.
        let valid_extended = format!(
            "CREATE UNIQUE INDEX idx_u_tenants ON munio.tenants (tenant_id);\n\
             CREATE TABLE munio.aux_table (id bigint PRIMARY KEY);\n\
             ALTER TABLE munio.aux_table ENABLE ROW LEVEL SECURITY;\n\
             CREATE OR REPLACE VIEW munio.v_ok WITH (security_invoker = true) AS SELECT 1;\n\
             ALTER VIEW munio.v_ok SET (security_invoker = true);\n\
             ALTER FUNCTION munio.munio_resolve_tenant_context() SECURITY DEFINER SET search_path = pg_catalog, pg_temp;\n\
             CREATE TABLE IF NOT EXISTS munio.tenants (tenant_id uuid PRIMARY KEY);\n\
             ALTER TABLE munio.tenants ENABLE ROW LEVEL SECURITY;\n\
             ALTER TABLE munio.tenants FORCE ROW LEVEL SECURITY;\n\
             CREATE POLICY p_r ON munio.tenants AS RESTRICTIVE FOR ALL TO munio_app USING ({pred}) WITH CHECK ({pred});\n\
             CREATE POLICY p_p ON munio.tenants AS PERMISSIVE FOR ALL TO munio_app USING ({pred}) WITH CHECK ({pred});\n\
             CREATE POLICY r_r ON munio.tenants AS RESTRICTIVE FOR SELECT TO munio_resolver USING ({rpred});\n\
             CREATE POLICY r_p ON munio.tenants AS PERMISSIVE FOR SELECT TO munio_resolver USING ({rpred});\n",
            pred = RLS_RESTRICTIVE_TENANT_PREDICATE,
            rpred = RLS_RESOLVER_TENANT_DISCOVERY_PREDICATE,
        );
        validate_schema_admission(
            &valid_extended,
            &["tenants"],
            &[RuntimeRole::App],
            &["munio.munio_resolve_tenant_context()"],
            &[],
        )?;

        // Resolver policies with drifted predicate, non-tenants table, or missing restrictive/permissive fail closed.
        let bad_resolver = format!(
            "{valid_extended}\n\
             CREATE POLICY r_bad_pred ON munio.tenants AS RESTRICTIVE FOR SELECT TO munio_resolver USING (true);\n\
             CREATE POLICY r_bad_tbl ON munio.durable_receipts AS RESTRICTIVE FOR SELECT TO munio_resolver USING ({rpred});\n",
            rpred = RLS_RESOLVER_TENANT_DISCOVERY_PREDICATE,
        );
        assert!(matches!(
            validate_schema_admission(
                &bad_resolver,
                &["tenants", "durable_receipts"],
                &[RuntimeRole::App],
                &["munio.munio_resolve_tenant_context()"],
                &[],
            ),
            Err(PgStoreError::SchemaAdmissionFailed(ref v))
                if v.iter().any(|x| matches!(x, SchemaAdmissionViolation::PredicateDrift { policy, .. } if policy == "r_bad_pred"))
                    && v.iter().any(|x| matches!(x, SchemaAdmissionViolation::PredicateDrift { policy, .. } if policy == "r_bad_tbl"))
        ));
        let missing_resolver = valid_extended
            .replace("CREATE POLICY r_r", "-- dropped")
            .replace("CREATE POLICY r_p", "-- dropped");
        assert!(matches!(
            validate_schema_admission(
                &missing_resolver,
                &["tenants"],
                &[RuntimeRole::App],
                &["munio.munio_resolve_tenant_context()"],
                &[],
            ),
            Err(PgStoreError::SchemaAdmissionFailed(ref v))
                if v.contains(&SchemaAdmissionViolation::MissingRestrictivePolicy {
                    table: "tenants".to_owned(),
                    role: "munio_resolver".to_owned(),
                }) && v.contains(&SchemaAdmissionViolation::MissingPermissivePolicy {
                    table: "tenants".to_owned(),
                    role: "munio_resolver".to_owned(),
                })
        ));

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
            SchemaAdmissionViolation::UnrecognizedDdl(m) if m == "DROP TABLE is forbidden"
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
CREATE FUNCTION munio.munio_resolve_tenant_context() RETURNS void SECURITY DEFINER SET search_path = pg_catalog, pg_temp LANGUAGE sql;
CREATE FUNCTION munio.munio_resolve_tenant_context() RETURNS void SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$ SELECT 'unterminated $$;
CREATE FUNCTION munio.munio_resolve_tenant_context() RETURNS void SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$ SET search_path = public; $$;
TRUNCATE munio.tenants;
"#;
        let Err(PgStoreError::SchemaAdmissionFailed(extra_violations)) = validate_schema_admission(
            extra_ddl,
            &["tenants"],
            &[RuntimeRole::App],
            &["munio.munio_resolve_tenant_context()"],
            &[],
        ) else {
            return Err(PgStoreError::WireProtocol(
                "expected SchemaAdmissionFailed for extra_ddl".to_owned(),
            ));
        };
        assert!(extra_violations.iter().any(|v| matches!(
            v,
            SchemaAdmissionViolation::UnrecognizedDdl(m) if m.contains("unadmitted DDL/SQL statement `create`")
        )));
        assert!(extra_violations.iter().any(|v| matches!(
            v,
            SchemaAdmissionViolation::UnrecognizedDdl(m) if m == "DROP TABLE is forbidden"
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
            SchemaAdmissionViolation::UnadmittedSecurityDefiner(name) if name == "munio.unadmitted_fn()"
        )));
        assert!(extra_violations.iter().any(|v| matches!(
            v,
            SchemaAdmissionViolation::AdmittedFunctionMissingPinnedSearchPath(name) if name == "munio.munio_resolve_tenant_context()"
        )));
        assert!(extra_violations.iter().any(|v| matches!(
            v,
            SchemaAdmissionViolation::UnrecognizedDdl(m) if m == "unadmitted ALTER FUNCTION on `munio.aux_fn()`"
        )));
        assert!(
            extra_violations
                .iter()
                .filter(|v| matches!(
                    v,
                    SchemaAdmissionViolation::AdmittedFunctionMutatesGucOrExecutesDynamicSql(name)
                        if name == "munio.munio_resolve_tenant_context()"
                ))
                .count()
                >= 3
        );
        assert!(extra_violations.iter().any(|v| matches!(
            v,
            SchemaAdmissionViolation::UnrecognizedDdl(msg) if msg.contains("unadmitted DDL/SQL statement `drop`")
        )));
        assert!(extra_violations.iter().any(|v| matches!(
            v,
            SchemaAdmissionViolation::UnrecognizedDdl(msg) if msg.contains("unadmitted DDL/SQL statement `alter`")
        )));
        assert!(extra_violations.iter().any(|v| matches!(
            v,
            SchemaAdmissionViolation::UnrecognizedDdl(msg) if msg.contains("unadmitted DDL/SQL statement `truncate`")
        )));
        Ok(())
    }

    #[test]
    fn lexer_comments_and_unicode_escapes_cover_every_error_and_surrogate_branch() {
        assert_eq!(skip_pg_ws_and_comments("  -- line\n  ok"), Ok("ok"));
        assert_eq!(skip_pg_ws_and_comments("-- eof-only"), Ok(""));
        assert_eq!(
            skip_pg_ws_and_comments("/* outer /* inner */ outer */tail"),
            Ok("tail")
        );
        assert!(skip_pg_ws_and_comments("/* unterminated /* nested */").is_err());

        assert_eq!(parse_dollar_tag("$1bad$"), None);
        assert_eq!(parse_dollar_tag("$unclosed"), None);

        assert!(parse_optional_uescape(" UESCAPE !").is_err());
        assert!(parse_optional_uescape(" UESCAPE ''").is_err());
        assert!(parse_optional_uescape(" UESCAPE 'ab'").is_err());
        assert!(parse_optional_uescape(" UESCAPE 'a'").is_err());
        assert!(parse_optional_uescape(" UESCAPE '+'").is_err());
        assert!(parse_optional_uescape(" UESCAPE ''''").is_err());
        assert!(parse_optional_uescape(" UESCAPE '\"'").is_err());
        assert!(parse_optional_uescape(" UESCAPE ' '").is_err());
        assert!(parse_optional_uescape(" UESCAPE '\0'").is_err());
        assert_eq!(
            parse_optional_uescape(" UESCAPE '!' rest"),
            Ok(('!', " rest"))
        );

        assert!(parse_hex_digits("ab", 4).is_err());
        assert!(parse_hex_digits("zzzz", 4).is_err());
        assert_eq!(parse_hex_digits("0041z", 4), Ok((0x41, "z")));

        assert!(decode_pg_unicode_escapes("a\0b", '\\').is_err());
        assert!(decode_pg_unicode_escapes("abc\\", '\\').is_err());
        assert_eq!(
            decode_pg_unicode_escapes("a\\\\b", '\\'),
            Ok("a\\b".to_owned())
        );
        assert_eq!(
            decode_pg_unicode_escapes("\\+000041", '\\'),
            Ok("A".to_owned())
        );
        assert!(decode_pg_unicode_escapes("\\+000000", '\\').is_err());
        assert!(decode_pg_unicode_escapes("\\+00D800", '\\').is_err());
        assert!(decode_pg_unicode_escapes("\\+FFFFFF", '\\').is_err());
        assert!(decode_pg_unicode_escapes("\\0000", '\\').is_err());
        assert_eq!(
            decode_pg_unicode_escapes("\\D83D\\DE00", '\\'),
            Ok("\u{1F600}".to_owned())
        );
        assert!(decode_pg_unicode_escapes("\\D83Dx", '\\').is_err());
        assert!(decode_pg_unicode_escapes("\\D83D\\0041", '\\').is_err());
        assert!(decode_pg_unicode_escapes("\\DE00", '\\').is_err());
        assert_eq!(
            decode_pg_unicode_escapes("\\0041", '\\'),
            Ok("A".to_owned())
        );

        assert!(lex_sql_script("SELECT U&'!0041' UESCAPE '!';").is_ok());
        let dotted = lex_sql_script("munio.();");
        assert!(dotted.is_ok());
        if let Ok(stmts) = dotted {
            assert!(parse_qualified_name(&stmts[0]).is_none());
        }
    }

    #[test]
    fn pg_type_and_function_signature_canonicalization_covers_all_aliases_and_errors() {
        assert_eq!(parse_pg_type_tokens(&[]), None);
        for (raw, expected) in [
            ("pg_catalog.int4", "integer"),
            ("custom.my_enum", "custom.my_enum"),
            ("double precision", "double precision"),
            ("character varying(64)", "character varying"),
            ("bit varying(8)", "bit varying"),
            ("timestamp with time zone", "timestamp with time zone"),
            ("timestamp without time zone", "timestamp without time zone"),
            ("time with time zone", "time with time zone"),
            ("time without time zone", "time without time zone"),
            ("timestamp(6) with time zone", "timestamp with time zone"),
            (
                "timestamp(6) without time zone",
                "timestamp without time zone",
            ),
            ("time(6) with time zone", "time with time zone"),
            ("time(6) without time zone", "time without time zone"),
            ("int2", "smallint"),
            ("int8", "bigint"),
            ("bool", "boolean"),
            ("float4", "real"),
            ("float8", "double precision"),
            ("varchar(32)", "character varying"),
            ("bpchar(4)", "character"),
            ("varbit(4)", "bit varying"),
            ("decimal(10, 2)", "numeric"),
            ("timestamptz", "timestamp with time zone"),
            ("timetz", "time with time zone"),
            ("text[]", "text[]"),
            ("text ARRAY", "text[]"),
            ("int[3]", "integer[]"),
        ] {
            let lexed = lex_sql_script(raw);
            assert!(lexed.is_ok(), "failed to lex `{raw}`");
            if let Ok(stmts) = lexed {
                assert_eq!(
                    parse_pg_type_tokens(&stmts[0]).as_deref(),
                    Some(expected),
                    "type mismatch for `{raw}`"
                );
            }
        }
        if let Ok(stmts) = lex_sql_script("int4 trailing") {
            assert_eq!(parse_pg_type_tokens(&stmts[0]), None);
        }

        // Function signature canonicalization (modes, defaults with nested parens, OUT omitted, errors).
        assert_eq!(
            canonicalize_admitted_fn_signature(
                "munio.f(IN a int4 DEFAULT coalesce(1, 2), OUT ignored text, INOUT b varchar(8) = 'x', VARIADIC c timestamptz[])"
            ),
            Ok("munio.f(integer, character varying, timestamp with time zone[])".to_owned())
        );
        for bad_sig in [
            "munio.f(); munio.g()",
            "unqualified(int4)",
            "munio.no_parens",
            "munio.trailing(int4) extra",
            "munio.empty_slot(int4, )",
            "munio.default_only(= 1)",
            "munio.mode_only(IN)",
            "munio.bad_named(p int4 extra)",
            "munio.bad_tok(())",
        ] {
            assert!(
                canonicalize_admitted_fn_signature(bad_sig).is_err(),
                "expected error for `{bad_sig}`"
            );
        }
        assert_eq!(
            canonicalize_oidvectortypes_signature("Munio", "EmptyFn", "   "),
            Ok("munio.emptyfn()".to_owned())
        );
        assert!(canonicalize_oidvectortypes_signature("munio", "f", "int4; text").is_err());
        assert_eq!(
            canonicalize_oidvectortypes_signature("munio", "f", "int4, text"),
            Ok("munio.f(integer, text)".to_owned())
        );
    }

    #[test]
    fn grant_and_revoke_validators_reject_every_malformed_or_excessive_privilege() {
        assert!(parse_grantee_list(&[], false).is_err());
        for bad_sql in [
            "GRANT SELECT ON munio.tenants TO ();",
            "GRANT SELECT ON munio.tenants TO PUBLIC;",
            "GRANT SELECT ON munio.tenants TO rogue_role;",
            "GRANT SELECT ON munio.tenants TO munio_app extra;",
            "GRANT SELECT ON munio.tenants TO munio_app,;",
            "GRANT SELECT ON munio.tenants TO munio_app WITH GRANT OPTION;",
            "GRANT munio_app TO munio_readonly;",
            "GRANT SELECT ON munio.tenants;",
            "GRANT SELECT ON ALL TABLES IN SCHEMA munio TO munio_app;",
            "GRANT CREATE ON SCHEMA munio TO munio_app;",
            "GRANT USAGE ON SCHEMA public TO munio_app;",
            "GRANT ALL ON FUNCTION munio.munio_guc_guard(text, text, bigint, text, text) TO munio_app;",
            "GRANT EXECUTE ON FUNCTION () TO munio_app;",
            "GRANT EXECUTE ON FUNCTION munio_guc_guard(text) TO munio_app;",
            "GRANT EXECUTE ON FUNCTION munio.munio_guc_guard TO munio_app;",
            "GRANT EXECUTE ON FUNCTION munio.munio_guc_guard(text) extra TO munio_app;",
            "GRANT EXECUTE ON FUNCTION munio.munio_guc_guard(()) TO munio_app;",
            "GRANT EXECUTE ON FUNCTION munio.unadmitted_fn(text) TO munio_app;",
            "GRANT SELECT ON () TO munio_app;",
            "GRANT SELECT ON munio.tenants, munio.sites TO munio_app;",
            "GRANT SELECT ON tenants TO munio_app;",
            "GRANT SELECT ON public.tenants TO munio_app;",
            "GRANT SELECT ON munio.unknown_table TO munio_app;",
            "GRANT ON munio.tenants TO munio_app;",
            "GRANT () ON munio.tenants TO munio_app;",
            "GRANT TRUNCATE ON munio.tenants TO munio_app;",
            "GRANT SELECT (id) ON munio.tenants TO munio_app;",
            "GRANT SELECT, ON munio.tenants TO munio_app;",
            "GRANT DELETE ON munio.tenants TO munio_readonly;",
            "REVOKE ALL FROM PUBLIC;",
            "REVOKE SELECT ON munio.tenants FROM PUBLIC;",
            "REVOKE ALL ON munio.tenants;",
            "REVOKE ALL ON munio.tenants FROM rogue_role;",
            "REVOKE ALL ON SCHEMA public FROM PUBLIC;",
            "REVOKE ALL ON FUNCTION () FROM PUBLIC;",
            "REVOKE ALL ON FUNCTION f() FROM PUBLIC;",
            "REVOKE ALL ON FUNCTION munio.f FROM PUBLIC;",
            "REVOKE ALL ON FUNCTION public.f() FROM PUBLIC;",
            "REVOKE ALL ON TABLE () FROM PUBLIC;",
            "REVOKE ALL ON TABLE tenants FROM PUBLIC;",
            "REVOKE ALL ON TABLE public.tenants FROM PUBLIC;",
            "REVOKE ALL ON TABLE munio.unknown_table FROM PUBLIC;",
        ] {
            assert!(
                matches!(
                    validate_schema_admission(bad_sql, &[], &[], &[], &[]),
                    Err(PgStoreError::SchemaAdmissionFailed(ref v)) if !v.is_empty()
                ),
                "expected admission failure for `{bad_sql}`"
            );
        }

        // Valid REVOKE with RESTRICT/CASCADE suffix and GRANT UPDATE/DELETE on admitted table pass.
        let valid_privs = "\
            REVOKE ALL PRIVILEGES ON SCHEMA \"munio\" FROM PUBLIC RESTRICT;\n\
            REVOKE ALL ON FUNCTION \"munio\".\"munio_guc_guard\"(text, text, bigint, text, text) FROM PUBLIC CASCADE;\n\
            REVOKE ALL ON TABLE \"munio\".\"tenants\" FROM PUBLIC;\n\
            GRANT UPDATE, DELETE ON TABLE \"munio\".\"tenants\" TO munio_app;\n\
            GRANT EXECUTE ON FUNCTION \"munio\".\"admitted_fn\"(integer) TO munio_app;\n";
        assert!(
            validate_schema_admission(valid_privs, &[], &[], &["munio.admitted_fn(int4)"], &[])
                .is_ok()
        );
    }

    #[test]
    fn validate_schema_admission_covers_remaining_ddl_branches() {
        let script = "\
            CREATE SCHEMA other;\n\
            CREATE INDEX idx_bad ON ();\n\
            CREATE INDEX idx_unqual ON tenants (id);\n\
            CREATE INDEX idx_other ON public.tenants (id);\n\
            CREATE TABLE () (id int);\n\
            CREATE TABLE unqual_tbl (id int);\n\
            CREATE TABLE public.other_tbl (id int);\n\
            CREATE TABLE munio.tenants (id uuid);\n\
            CREATE TABLE munio.tenants (id uuid);\n\
            ALTER VIEW () SET (security_invoker = true);\n\
            ALTER VIEW unqual_v SET (security_invoker = true);\n\
            ALTER VIEW public.other_v SET (security_invoker = true);\n\
            CREATE VIEW unqual_cv AS SELECT 1;\n\
            CREATE VIEW public.other_cv WITH (security_invoker = true) AS SELECT 1;\n\
            CREATE VIEW munio.good_v WITH (security_invoker = true) AS SELECT 1;\n\
            ALTER FUNCTION () COST 1;\n\
            ALTER FUNCTION unqual_f() COST 1;\n\
            ALTER FUNCTION munio.no_args COST 1;\n\
            ALTER FUNCTION munio.bad_args(()) COST 1;\n\
            ALTER FUNCTION munio.admitted_sd() OWNER TO munio_app;\n\
            ALTER FUNCTION munio.admitted_sd() SET SCHEMA public;\n\
            ALTER FUNCTION munio.admitted_sd() RENAME TO other_sd;\n\
            ALTER FUNCTION munio.admitted_sd() SET search_path FROM CURRENT;\n\
            ALTER FUNCTION munio.admitted_sd() SECURITY DEFINER;\n\
            CREATE FUNCTION () RETURNS void LANGUAGE sql AS $$ SELECT 1 $$;
            CREATE FUNCTION unqual_cf() RETURNS void LANGUAGE sql AS $$ SELECT 1 $$;
            CREATE FUNCTION munio.no_args_cf RETURNS void LANGUAGE sql AS $$ SELECT 1 $$;
            CREATE FUNCTION munio.bad_args_cf(()) RETURNS void LANGUAGE sql AS $$ SELECT 1 $$;
            CREATE FUNCTION public.invoker_cf() RETURNS void SET search_path = pg_catalog, pg_temp LANGUAGE sql AS $$ SELECT 1 $$;
            CREATE FUNCTION munio.unpinned_invoker_cf() RETURNS void LANGUAGE sql AS $$ SELECT 1 $$;
        ";
        let res = validate_schema_admission(
            script,
            &["tenants"],
            &[RuntimeRole::App],
            &["unqualified_admitted()", "munio.admitted_sd()"],
            &[],
        );
        assert!(matches!(
            res,
            Err(PgStoreError::SchemaAdmissionFailed(ref v)) if v.len() >= 20
        ));
    }

    #[test]
    fn verified_migrator_and_catalog_connection_guard_every_error_and_accessor()
    -> Result<(), PgStoreError> {
        struct FlexConn {
            health: crate::wire::ConnectionHealth,
            tx_status: PgTransactionStatus,
            tx_status_after_empty: Option<PgTransactionStatus>,
            version: Option<crate::wire::PgServerVersion>,
            responses: Vec<Result<crate::wire::QueryResult, PgStoreError>>,
        }

        impl FlexConn {
            fn base_migrator(
                responses: Vec<Result<crate::wire::QueryResult, PgStoreError>>,
            ) -> Self {
                Self {
                    health: crate::wire::ConnectionHealth::Healthy,
                    tx_status: PgTransactionStatus::Idle,
                    tx_status_after_empty: None,
                    version: Some(crate::wire::PgServerVersion {
                        major: 17,
                        minor: 12,
                        is_prerelease: false,
                    }),
                    responses,
                }
            }
        }

        impl crate::wire::PgConnection for FlexConn {
            fn health(&self) -> crate::wire::ConnectionHealth {
                self.health
            }

            fn transaction_status(&self) -> PgTransactionStatus {
                self.tx_status
            }

            fn mark_poisoned(&mut self) {
                self.health = crate::wire::ConnectionHealth::Poisoned;
            }

            fn query_simple(
                &mut self,
                _sql: &str,
            ) -> Result<crate::wire::QueryResult, PgStoreError> {
                if self.health == crate::wire::ConnectionHealth::Poisoned {
                    return Err(PgStoreError::ConnectionPoisoned);
                }
                if self.responses.is_empty() {
                    return Err(PgStoreError::TransportIo("exhausted".to_owned()));
                }
                let out = self.responses.remove(0);
                if self.responses.is_empty()
                    && let Some(next_tx) = self.tx_status_after_empty
                {
                    self.tx_status = next_tx;
                }
                out
            }

            fn query_params(
                &mut self,
                _sql: &str,
                _params: &[Option<&str>],
            ) -> Result<crate::wire::QueryResult, PgStoreError> {
                self.query_simple("")
            }

            fn backend_pid(&self) -> u32 {
                701
            }

            fn server_version(&self) -> Option<crate::wire::PgServerVersion> {
                self.version
            }
        }

        let pooling_ok = || {
            vec![
                Ok(crate::wire::QueryResult::default()),
                Ok(crate::wire::QueryResult {
                    rows: vec![crate::wire::PgRow::new(vec![
                        Some("701".to_owned()),
                        Some("3/10".to_owned()),
                    ])],
                    command_tag: "SELECT 1".to_owned(),
                }),
                Ok(crate::wire::QueryResult {
                    rows: vec![crate::wire::PgRow::new(vec![
                        Some("701".to_owned()),
                        Some("3/10".to_owned()),
                    ])],
                    command_tag: "SELECT 1".to_owned(),
                }),
                Ok(crate::wire::QueryResult::default()),
            ]
        };

        // 1. Pre-query establish failures.
        let mut poisoned = FlexConn::base_migrator(Vec::new());
        poisoned.health = crate::wire::ConnectionHealth::Poisoned;
        assert!(matches!(
            VerifiedMigratorConnection::establish(poisoned),
            Err(PgStoreError::ConnectionPoisoned)
        ));

        let mut non_idle = FlexConn::base_migrator(Vec::new());
        non_idle.tx_status = PgTransactionStatus::InTransaction;
        assert!(matches!(
            VerifiedMigratorConnection::establish(non_idle),
            Err(PgStoreError::WireProtocol(_))
        ));

        let mut no_ver = FlexConn::base_migrator(Vec::new());
        no_ver.version = None;
        assert!(matches!(
            VerifiedMigratorConnection::establish(no_ver),
            Err(PgStoreError::WireProtocol(_))
        ));

        let mut old_ver = FlexConn::base_migrator(Vec::new());
        old_ver.version = Some(crate::wire::PgServerVersion {
            major: 14,
            minor: 9,
            is_prerelease: false,
        });
        assert!(matches!(
            VerifiedMigratorConnection::establish(old_ver),
            Err(PgStoreError::UnsupportedServerVersion { .. })
        ));

        // 2. Pooling probe statement-pooling and query error.
        let stmt_pool = FlexConn::base_migrator(vec![
            Ok(crate::wire::QueryResult::default()),
            Ok(crate::wire::QueryResult {
                rows: vec![crate::wire::PgRow::new(vec![
                    Some("701".to_owned()),
                    Some("3/10".to_owned()),
                ])],
                command_tag: "SELECT 1".to_owned(),
            }),
            Ok(crate::wire::QueryResult {
                rows: vec![crate::wire::PgRow::new(vec![
                    Some("999".to_owned()),
                    Some("3/11".to_owned()),
                ])],
                command_tag: "SELECT 1".to_owned(),
            }),
            Ok(crate::wire::QueryResult::default()),
        ]);
        assert!(matches!(
            VerifiedMigratorConnection::establish(stmt_pool),
            Err(PgStoreError::StatementPoolingRefused)
        ));

        let pool_err =
            FlexConn::base_migrator(vec![Err(PgStoreError::TransportIo("pool err".to_owned()))]);
        assert!(matches!(
            VerifiedMigratorConnection::establish(pool_err),
            Err(PgStoreError::TransportIo(_))
        ));

        // 3. Posture query errors, empty rows, missing columns, wrong role, forbidden flags, bad bool.
        let mut r = pooling_ok();
        r.push(Err(PgStoreError::TransportIo("posture err".to_owned())));
        assert!(VerifiedMigratorConnection::establish(FlexConn::base_migrator(r)).is_err());

        let mut r = pooling_ok();
        r.push(Ok(crate::wire::QueryResult::default()));
        assert!(VerifiedMigratorConnection::establish(FlexConn::base_migrator(r)).is_err());

        for bad_row in [
            vec![None, Some(MIGRATOR_ROLE_NAME.to_owned())],
            vec![Some(MIGRATOR_ROLE_NAME.to_owned()), None],
            vec![
                Some("munio_app".to_owned()),
                Some(MIGRATOR_ROLE_NAME.to_owned()),
                Some("f".to_owned()),
                Some("f".to_owned()),
                Some("f".to_owned()),
                Some("f".to_owned()),
                Some("f".to_owned()),
            ],
            vec![
                Some(MIGRATOR_ROLE_NAME.to_owned()),
                Some(MIGRATOR_ROLE_NAME.to_owned()),
                Some("maybe".to_owned()),
                Some("f".to_owned()),
                Some("f".to_owned()),
                Some("f".to_owned()),
                Some("f".to_owned()),
            ],
            vec![
                Some(MIGRATOR_ROLE_NAME.to_owned()),
                Some(MIGRATOR_ROLE_NAME.to_owned()),
                Some("t".to_owned()),
                Some("f".to_owned()),
                Some("f".to_owned()),
                Some("f".to_owned()),
                Some("f".to_owned()),
            ],
        ] {
            let mut r = pooling_ok();
            r.push(Ok(crate::wire::QueryResult {
                rows: vec![crate::wire::PgRow::new(bad_row)],
                command_tag: "SELECT 1".to_owned(),
            }));
            assert!(VerifiedMigratorConnection::establish(FlexConn::base_migrator(r)).is_err());
        }

        // 4. Members query error, empty rows, empty role name, NULL role name, forbidden role, non-idle after.
        let valid_posture_row = || {
            Ok(crate::wire::QueryResult {
                rows: vec![crate::wire::PgRow::new(vec![
                    Some(MIGRATOR_ROLE_NAME.to_owned()),
                    Some(MIGRATOR_ROLE_NAME.to_owned()),
                    Some("f".to_owned()),
                    Some("f".to_owned()),
                    Some("f".to_owned()),
                    Some("f".to_owned()),
                    Some("f".to_owned()),
                ])],
                command_tag: "SELECT 1".to_owned(),
            })
        };

        for member_res in [
            Err(PgStoreError::TransportIo("members err".to_owned())),
            Ok(crate::wire::QueryResult::default()),
            Ok(crate::wire::QueryResult {
                rows: vec![crate::wire::PgRow::new(vec![Some(String::new())])],
                command_tag: "SELECT 1".to_owned(),
            }),
            Ok(crate::wire::QueryResult {
                rows: vec![crate::wire::PgRow::new(vec![None])],
                command_tag: "SELECT 1".to_owned(),
            }),
            Ok(crate::wire::QueryResult {
                rows: vec![crate::wire::PgRow::new(vec![Some("munio_app".to_owned())])],
                command_tag: "SELECT 1".to_owned(),
            }),
        ] {
            let mut r = pooling_ok();
            r.push(valid_posture_row());
            r.push(member_res);
            assert!(VerifiedMigratorConnection::establish(FlexConn::base_migrator(r)).is_err());
        }

        let mut r = pooling_ok();
        r.push(valid_posture_row());
        r.push(Ok(crate::wire::QueryResult {
            rows: vec![crate::wire::PgRow::new(vec![Some(
                MIGRATOR_ROLE_NAME.to_owned(),
            )])],
            command_tag: "SELECT 1".to_owned(),
        }));
        let mut left_non_idle = FlexConn::base_migrator(r);
        left_non_idle.tx_status_after_empty = Some(PgTransactionStatus::InTransaction);
        assert!(matches!(
            VerifiedMigratorConnection::establish(left_non_idle),
            Err(PgStoreError::WireProtocol(_))
        ));

        // 5. Happy migrator accessors + install_admitted_ddl_script error branches.
        let mut mig = CatalogStubConn::with_migrator_responses(vec![])?;
        assert_eq!(mig.health(), crate::wire::ConnectionHealth::Healthy);
        assert_eq!(mig.transaction_status(), PgTransactionStatus::Idle);
        assert_eq!(mig.backend_pid(), 700);
        assert!(mig.server_version().is_some());
        assert_eq!(mig.connection().backend_pid(), 700);
        mig.conn_mut().tx_status = PgTransactionStatus::InTransaction;
        assert!(matches!(
            install_admitted_ddl_script(&mut mig, "CREATE SCHEMA \"munio\";", &[], &[], &[], &[]),
            Err(PgStoreError::WireProtocol(_))
        ));
        assert!(matches!(
            install_admitted_ddl_script(&mut mig, "CREATE SCHEMA \"munio\";", &[], &[], &[], &[]),
            Err(PgStoreError::ConnectionPoisoned)
        ));
        let _inner = mig.into_inner();

        let mut mig_begin_err = CatalogStubConn::with_migrator_responses(vec![Err(
            PgStoreError::TransportIo("begin fail".to_owned()),
        )])?;
        assert!(
            install_admitted_ddl_script(
                &mut mig_begin_err,
                "CREATE SCHEMA \"munio\";",
                &[],
                &[],
                &[],
                &[]
            )
            .is_err()
        );

        let mut mig_ddl_err = CatalogStubConn::with_migrator_responses(vec![
            Ok(crate::wire::QueryResult {
                rows: Vec::new(),
                command_tag: "BEGIN".to_owned(),
            }),
            Err(PgStoreError::ServerError {
                sqlstate: "42P01".to_owned(),
                message: "ddl err".to_owned(),
            }),
            Ok(crate::wire::QueryResult {
                rows: Vec::new(),
                command_tag: "ROLLBACK".to_owned(),
            }),
        ])?;
        assert!(
            install_admitted_ddl_script(
                &mut mig_ddl_err,
                "CREATE SCHEMA \"munio\";",
                &[],
                &[],
                &[],
                &[]
            )
            .is_err()
        );

        let mut mig_bad_commit_tag = CatalogStubConn::with_migrator_responses(vec![
            Ok(crate::wire::QueryResult {
                rows: Vec::new(),
                command_tag: "BEGIN".to_owned(),
            }),
            Ok(crate::wire::QueryResult::default()),
            Ok(crate::wire::QueryResult {
                rows: Vec::new(),
                command_tag: "ROLLBACK".to_owned(),
            }),
        ])?;
        assert!(matches!(
            install_admitted_ddl_script(
                &mut mig_bad_commit_tag,
                "CREATE SCHEMA \"munio\";",
                &[],
                &[],
                &[],
                &[]
            ),
            Err(PgStoreError::WireProtocol(_))
        ));

        let mut mig_commit_err = CatalogStubConn::with_migrator_responses(vec![
            Ok(crate::wire::QueryResult {
                rows: Vec::new(),
                command_tag: "BEGIN".to_owned(),
            }),
            Ok(crate::wire::QueryResult::default()),
            Err(PgStoreError::TransportIo("commit fail".to_owned())),
        ])?;
        assert!(
            install_admitted_ddl_script(
                &mut mig_commit_err,
                "CREATE SCHEMA \"munio\";",
                &[],
                &[],
                &[],
                &[]
            )
            .is_err()
        );

        // 6. VerifiedCatalogConnection::verify + reverify + accessors + verify_installed_catalog_rls_posture guards.
        struct CanonicalCatalogConn {
            health: crate::wire::ConnectionHealth,
            tx_status: PgTransactionStatus,
            tx_status_after_guard_rules: Option<PgTransactionStatus>,
            fail_after_rule_queries: Option<usize>,
            rule_query_count: usize,
        }

        impl CanonicalCatalogConn {
            fn establish_role(
                tx_status_after_guard_rules: Option<PgTransactionStatus>,
            ) -> Result<VerifiedRoleConnection<Self>, PgStoreError> {
                Self::establish_role_with_limit(tx_status_after_guard_rules, None)
            }

            fn establish_role_with_limit(
                tx_status_after_guard_rules: Option<PgTransactionStatus>,
                fail_after_rule_queries: Option<usize>,
            ) -> Result<VerifiedRoleConnection<Self>, PgStoreError> {
                VerifiedRoleConnection::establish(
                    Self {
                        health: crate::wire::ConnectionHealth::Healthy,
                        tx_status: PgTransactionStatus::Idle,
                        tx_status_after_guard_rules,
                        fail_after_rule_queries,
                        rule_query_count: 0,
                    },
                    RuntimeRole::App,
                )
            }
        }

        impl crate::wire::PgConnection for CanonicalCatalogConn {
            fn health(&self) -> crate::wire::ConnectionHealth {
                self.health
            }

            fn transaction_status(&self) -> PgTransactionStatus {
                self.tx_status
            }

            fn mark_poisoned(&mut self) {
                self.health = crate::wire::ConnectionHealth::Poisoned;
            }

            fn query_simple(
                &mut self,
                sql: &str,
            ) -> Result<crate::wire::QueryResult, PgStoreError> {
                if self.health == crate::wire::ConnectionHealth::Poisoned {
                    return Err(PgStoreError::ConnectionPoisoned);
                }
                if sql == RuntimeRole::posture_check_sql() {
                    return Ok(crate::wire::QueryResult {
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
                    });
                }
                if sql == RuntimeRole::member_roles_check_sql() {
                    return Ok(crate::wire::QueryResult {
                        rows: vec![crate::wire::PgRow::new(vec![Some("munio_app".to_owned())])],
                        command_tag: "SELECT 1".to_owned(),
                    });
                }
                if sql == RuntimeRole::ownership_check_sql() {
                    return Ok(crate::wire::QueryResult {
                        rows: vec![crate::wire::PgRow::new(vec![Some("0".to_owned())])],
                        command_tag: "SELECT 1".to_owned(),
                    });
                }
                if sql == "BEGIN" || sql == "ROLLBACK" {
                    return Ok(crate::wire::QueryResult::default());
                }
                if sql.contains("pg_catalog.pg_locks") {
                    return Ok(crate::wire::QueryResult {
                        rows: vec![crate::wire::PgRow::new(vec![
                            Some("700".to_owned()),
                            Some("3/10".to_owned()),
                        ])],
                        command_tag: "SELECT 1".to_owned(),
                    });
                }
                if let Some(res) = mock_canonical_catalog_query(sql) {
                    if sql.contains("FROM pg_catalog.pg_rewrite r") {
                        self.rule_query_count += 1;
                        if let Some(limit) = self.fail_after_rule_queries
                            && self.rule_query_count > limit
                        {
                            return Err(PgStoreError::TransportIo(
                                "catalog drift/io failure on reverify".to_owned(),
                            ));
                        }
                        if let Some(next_tx) = self.tx_status_after_guard_rules {
                            self.tx_status = next_tx;
                        }
                    }
                    return Ok(res);
                }
                Err(PgStoreError::WireProtocol(format!(
                    "unexpected query in CanonicalCatalogConn: {sql}"
                )))
            }

            fn query_params(
                &mut self,
                sql: &str,
                _params: &[Option<&str>],
            ) -> Result<crate::wire::QueryResult, PgStoreError> {
                self.query_simple(sql)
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

        let role_conn = CanonicalCatalogConn::establish_role(None)?;
        let mut verified = VerifiedCatalogConnection::verify(role_conn)?;
        assert_eq!(verified.role(), RuntimeRole::App);
        assert_eq!(verified.health(), crate::wire::ConnectionHealth::Healthy);
        assert_eq!(verified.transaction_status(), PgTransactionStatus::Idle);
        assert_eq!(verified.backend_pid(), 700);
        assert!(verified.server_version().is_some());
        assert_eq!(verified.connection().backend_pid(), 700);
        assert_eq!(verified.verified_role().role(), RuntimeRole::App);
        verified.reverify()?;

        // VerifiedCatalogConnection::reverify must propagate catalog/transport errors.
        let role_conn_fail = CanonicalCatalogConn::establish_role_with_limit(None, Some(1))?;
        let mut verified_fail = VerifiedCatalogConnection::verify(role_conn_fail)?;
        assert!(matches!(
            verified_fail.reverify(),
            Err(PgStoreError::TransportIo(_))
        ));

        let mut raw_role = verified.into_verified_role();
        raw_role.conn_mut().tx_status = PgTransactionStatus::InTransaction;
        assert!(matches!(
            verify_installed_catalog_rls_posture(&mut raw_role),
            Err(PgStoreError::WireProtocol(_))
        ));
        assert!(matches!(
            verify_installed_catalog_rls_posture(&mut raw_role),
            Err(PgStoreError::ConnectionPoisoned)
        ));

        // Catalog verification leaving non-idle fails closed.
        let mut rc =
            CanonicalCatalogConn::establish_role(Some(PgTransactionStatus::InTransaction))?;
        assert!(matches!(
            verify_installed_catalog_rls_posture(&mut rc),
            Err(PgStoreError::WireProtocol(_))
        ));

        // Additional boundary checks catching identifier, UESCAPE, signature, DDL, migrator, and rollback guards.
        assert!(is_pg_ident_start('é'));
        assert!(!is_pg_ident_start('\u{00A0}'));
        assert!(is_pg_ident_cont('é'));
        assert!(!is_pg_ident_cont('\u{00A0}'));
        assert!(lex_sql_script("U&'a' UESCAPE ' '").is_err());
        assert!(lex_sql_script("U&'a' UESCAPE '\0'").is_err());
        assert!(lex_sql_script(r"U&'\aéé'").is_err());
        assert_eq!(
            canonicalize_admitted_fn_signature("munio.f(a numeric(1 = 2))"),
            Ok("munio.f(numeric)".to_owned())
        );
        assert!(canonicalize_admitted_fn_signature("munio.bad_tok('x' int4)").is_err());

        for bad_schema in [
            r#"CREATE SCHEMA "other";"#,
            r#"CREATE SCHEMA "munio" AUTHORIZATION munio_migrator;"#,
        ] {
            let Err(PgStoreError::SchemaAdmissionFailed(v)) =
                validate_schema_admission(bad_schema, &[], &[], &[], &[])
            else {
                return Err(PgStoreError::WireProtocol(format!(
                    "expected SchemaAdmission error for `{bad_schema}`"
                )));
            };
            assert!(
                v.iter()
                    .any(|e| matches!(e, SchemaAdmissionViolation::UnrecognizedDdl(_))),
                "expected UnrecognizedDdl for `{bad_schema}`, got {v:?}"
            );
        }

        // Non-munio DROP TABLE must not reset protected munio.tenants RLS state.
        let schema = CanonicalPgSchema::build()?;
        let table_names: Vec<&str> = CoreTable::ALL.iter().map(|t| t.as_str()).collect();

        // munio_resolver policy with any single forbidden attribute (non-tenants table,
        // non-SELECT command without WITH CHECK, or FOR SELECT with WITH CHECK) must be rejected
        // with PredicateDrift.
        for (bad_table, bad_policy, extra_stmt) in [
            (
                "durable_receipts",
                "rls_r_receipts_munio_resolver",
                format!(
                    r#"CREATE POLICY "rls_r_receipts_munio_resolver" ON "munio"."durable_receipts" AS RESTRICTIVE FOR SELECT TO "munio_resolver" USING ({RLS_RESOLVER_TENANT_DISCOVERY_PREDICATE});"#
                ),
            ),
            (
                "tenants",
                "rls_r_tenants_res_delete",
                format!(
                    r#"CREATE POLICY "rls_r_tenants_res_delete" ON "munio"."tenants" AS RESTRICTIVE FOR DELETE TO "munio_resolver" USING ({RLS_RESOLVER_TENANT_DISCOVERY_PREDICATE});"#
                ),
            ),
            (
                "tenants",
                "rls_r_tenants_res_with_check",
                format!(
                    r#"CREATE POLICY "rls_r_tenants_res_with_check" ON "munio"."tenants" AS RESTRICTIVE FOR SELECT TO "munio_resolver" USING ({RLS_RESOLVER_TENANT_DISCOVERY_PREDICATE}) WITH CHECK (true);"#
                ),
            ),
        ] {
            let mut bad_ddl = schema.full_ddl().to_owned();
            bad_ddl.push_str(&extra_stmt);
            let Err(PgStoreError::SchemaAdmissionFailed(res_wrong_v)) = validate_schema_admission(
                &bad_ddl,
                &table_names,
                RuntimeRole::TENANT_RUNTIME_ROLES,
                &[],
                &[],
            ) else {
                return Err(PgStoreError::WireProtocol(format!(
                    "expected SchemaAdmissionFailed for resolver policy `{bad_policy}`"
                )));
            };
            assert!(
                res_wrong_v.iter().any(|e| matches!(
                    e,
                    SchemaAdmissionViolation::PredicateDrift { table, policy }
                        if table == bad_table && policy == bad_policy
                )),
                "expected PredicateDrift for resolver policy `{bad_policy}` on `{bad_table}`, got {res_wrong_v:?}"
            );
        }

        let mut with_other_drop = schema.full_ddl().to_owned();
        with_other_drop.push_str(r#"DROP TABLE "other"."tenants";"#);
        let Err(PgStoreError::SchemaAdmissionFailed(drop_v)) = validate_schema_admission(
            &with_other_drop,
            &table_names,
            RuntimeRole::TENANT_RUNTIME_ROLES,
            &[],
            &[],
        ) else {
            return Err(PgStoreError::WireProtocol(
                "expected SchemaAdmission error for non-munio DROP TABLE".to_owned(),
            ));
        };
        assert!(
            !drop_v
                .iter()
                .any(|e| matches!(e, SchemaAdmissionViolation::MissingEnableRls(_))),
            "non-munio DROP TABLE must not reset munio.tenants RLS state: {drop_v:?}"
        );
        assert!(drop_v.iter().any(|e| matches!(
            e,
            SchemaAdmissionViolation::UnrecognizedDdl(msg) if msg == "DROP TABLE is forbidden"
        )));

        // Forbidden ALTER FUNCTION clauses on an admitted SECURITY DEFINER function.
        let admitted_fn = ["munio.admitted_fn(text)"];
        for clause in [
            "OWNER TO rogue",
            "SET SCHEMA public",
            "RENAME TO evil",
            "SET search_path FROM CURRENT",
        ] {
            let ddl = format!(
                "ALTER FUNCTION \"munio\".\"admitted_fn\"(text) SECURITY DEFINER SET search_path = pg_catalog, pg_temp {clause};"
            );
            let Err(PgStoreError::SchemaAdmissionFailed(v)) =
                validate_schema_admission(&ddl, &[], &[], &admitted_fn, &[])
            else {
                return Err(PgStoreError::WireProtocol(format!(
                    "expected SchemaAdmission error for `{clause}`"
                )));
            };
            assert!(
                v.iter().any(|e| matches!(
                    e,
                    SchemaAdmissionViolation::UnrecognizedDdl(msg) if msg.contains("forbidden ALTER FUNCTION clause")
                )),
                "expected forbidden ALTER FUNCTION clause for `{clause}`, got {v:?}"
            );
        }
        let Err(PgStoreError::SchemaAdmissionFailed(unadm_alter)) = validate_schema_admission(
            r#"ALTER FUNCTION "munio"."other"() SECURITY DEFINER SET search_path TO pg_catalog, pg_temp SET foo = from bar;"#,
            &[],
            &[],
            &admitted_fn,
            &[],
        ) else {
            return Err(PgStoreError::WireProtocol(
                "expected SchemaAdmission error for unadmitted ALTER FUNCTION".to_owned(),
            ));
        };
        assert!(
            unadm_alter
                .iter()
                .any(|e| matches!(e, SchemaAdmissionViolation::UnadmittedSecurityDefiner(_)))
        );
        assert!(!unadm_alter.iter().any(|e| matches!(
            e,
            SchemaAdmissionViolation::UnrecognizedDdl(msg) if msg.contains("forbidden ALTER FUNCTION clause")
        )));

        // Trailing SECURITY DEFINER after `AS $$ ... $$` when `AS` is past token index 2 (`pos + 2 != pos * 2`).
        let Err(PgStoreError::SchemaAdmissionFailed(trailing_sd)) = validate_schema_admission(
            r#"CREATE FUNCTION "munio"."trailing_sd"() RETURNS text LANGUAGE plpgsql AS $$ BEGIN RETURN 'ok'; END; $$ SECURITY DEFINER SET search_path = pg_catalog, pg_temp;"#,
            &[],
            &[],
            &admitted_fn,
            &[],
        ) else {
            return Err(PgStoreError::WireProtocol(
                "expected SchemaAdmission error for trailing SECURITY DEFINER".to_owned(),
            ));
        };
        assert!(
            trailing_sd
                .iter()
                .any(|e| matches!(e, SchemaAdmissionViolation::UnadmittedSecurityDefiner(_)))
        );

        // Migrator establish rejects session_user mismatch even when current_user matches, and classifies empty member as WireProtocol.
        {
            let mut r = pooling_ok();
            r.push(Ok(crate::wire::QueryResult {
                rows: vec![crate::wire::PgRow::new(vec![
                    Some(MIGRATOR_ROLE_NAME.to_owned()),
                    Some("rogue".to_owned()),
                    Some("f".to_owned()),
                    Some("f".to_owned()),
                    Some("f".to_owned()),
                    Some("f".to_owned()),
                    Some("f".to_owned()),
                ])],
                command_tag: "SELECT 1".to_owned(),
            }));
            assert!(matches!(
                VerifiedMigratorConnection::establish(FlexConn::base_migrator(r)),
                Err(PgStoreError::AuthenticationFailed(_))
            ));
        }
        {
            let mut r = pooling_ok();
            r.push(valid_posture_row());
            r.push(Ok(crate::wire::QueryResult {
                rows: vec![crate::wire::PgRow::new(vec![Some(String::new())])],
                command_tag: "SELECT 1".to_owned(),
            }));
            assert!(matches!(
                VerifiedMigratorConnection::establish(FlexConn::base_migrator(r)),
                Err(PgStoreError::WireProtocol(_))
            ));
        }

        // install_admitted_ddl_script issues ROLLBACK when the connection is still healthy.
        assert!(mig_ddl_err.into_inner().responses.is_empty());

        Ok(())
    }
}

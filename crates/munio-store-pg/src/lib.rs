#![forbid(unsafe_code)]
//! PostgreSQL multi-tenant row-level security (RLS) transaction wrapper, runtime role register,
//! static schema admission validator, GUC integrity auditing, and persistence stores for Munio.
//!
//! # Architecture Overview
//!
//! - [`wire`]: Pure-Rust PostgreSQL v3.0 wire protocol codec (`#![forbid(unsafe_code)]`, zero
//!   third-party network or SQL crates), minimum security patch floor enforcement
//!   (`15.20+`, `16.16+`, `17.12+`, `18.7+`, `19.0+`), statement-pooling probe, and
//!   [`wire::PgConnection`] / [`wire::TcpPgConnection`].
//! - [`roles`]: Normative seven-role tenant runtime register plus pre-context `munio_resolver`,
//!   least-privilege table-operation matrix, and session role posture verification.
//! - [`schema`]: Single canonical pre-`v0.1.0` schema (`munio` schema, 5 core tables, 35
//!   per-role `TenantRlsDdl` bundles, `ResolverRlsDdl`, and `munio.munio_guc_guard`) plus static
//!   schema admission validation.
//! - [`tenant_tx`]: Type-state [`tenant_tx::TenantTx`] enforcing clean session baseline checks,
//!   all 8 canonical `ContextGucStatement::ALL` bindings, closed [`tenant_tx::QueryTemplate`]
//!   execution with per-statement `munio_guc_guard` digests, post-binding savepoint stack
//!   tracking, pre-commit 8-GUC re-verification, and poison-on-drop semantics.
//! - [`guc_audit`]: Out-of-band `security.rls.guc_rebind_detected` and
//!   `security.rls.guc_audit_coverage_lost` alerts, `pg_stat_statements` shape auditing, and
//!   1-to-1 per-statement guard journal reconciliation.
//! - [`floor_store`]: [`floor_store::PgMonotonicFloorStore`] (anchor-first two-phase commits and
//!   restore-admission execution fencing), [`floor_store::PgDurableReceiptStore`],
//!   [`floor_store::PgOutboxStore`], and [`floor_store::PgIdempotencyStore`].
//!
//! # Example
//!
//! ```rust
//! use munio_store_pg::roles::{CoreTable, RuntimeRole};
//! use munio_store_pg::schema::{CanonicalPgSchema, validate_schema_admission};
//! use munio_store_pg::tenant_tx::QueryTemplate;
//! use munio_store_pg::wire::{PgServerVersion, enforce_postgres_version_floor};
//!
//! enforce_postgres_version_floor(PgServerVersion { major: 17, minor: 12 })?;
//!
//! let schema = CanonicalPgSchema::build()?;
//! let tables: Vec<&str> = CoreTable::ALL.iter().map(|t| t.as_str()).collect();
//! let templates: Vec<&str> = QueryTemplate::ALL.iter().map(|t| t.sql()).collect();
//! validate_schema_admission(
//!     schema.full_ddl(),
//!     &tables,
//!     RuntimeRole::TENANT_RUNTIME_ROLES,
//!     &[],
//!     &templates,
//! )?;
//! # Ok::<(), munio_store_pg::error::PgStoreError>(())
//! ```

pub mod error;
pub mod floor_store;
pub mod guc_audit;
pub mod roles;
pub mod schema;
pub mod tenant_tx;
pub mod wire;

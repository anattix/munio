#![forbid(unsafe_code)]
//! PostgreSQL multi-tenant row-level security (RLS) transaction wrapper, runtime role register,
//! static and live catalog schema admission validation, GUC integrity auditing, SCRAM-SHA-256
//! authentication, and persistence stores for Munio.
//!
//! # Architecture Overview
//!
//! - [`scram`]: Pure-Rust `#![forbid(unsafe_code)]` RFC 5802 / RFC 7677 `SCRAM-SHA-256` and
//!   `SCRAM-SHA-256-PLUS` (RFC 5929 `tls-server-end-point` channel binding) client state machine
//!   with constant-time server-signature verification and zeroizing password custody.
//! - [`wire`]: Pure-Rust PostgreSQL v3.0 wire protocol codec (`#![forbid(unsafe_code)]`, zero
//!   third-party network or SQL crates), GA-only security patch floor enforcement
//!   (`15.20+`, `16.16+`, `17.12+`, `18.7+`, `19.0+` — prerelease tags refused), statement-pooling
//!   probe, deadline-bounded blocking I/O, and [`wire::PgConnection`] / [`wire::PgStreamConnection`]
//!   (TCP `SSLRequest` + caller-supplied [`wire::PgTlsConnector`] plus local Unix domain socket
//!   support).
//! - [`roles`]: Normative seven-role tenant runtime register plus pre-context `munio_resolver`,
//!   least-privilege table-operation matrix, transitive role-membership and schema/table ownership
//!   verification, and type-state [`roles::VerifiedRoleConnection`].
//! - [`schema`]: Single canonical pre-`v0.1.0` schema (`munio` schema, 6 core tables, 42
//!   per-role `TenantRlsDdl` bundles, `ResolverRlsDdl`, and length-framed `munio.munio_guc_guard`)
//!   plus default-deny static DDL admission, admitted DDL installation, live PostgreSQL catalog
//!   RLS verification, and type-state [`schema::VerifiedCatalogConnection`].
//! - [`tenant_tx`]: Type-state [`tenant_tx::TenantTx`] requiring
//!   [`schema::VerifiedCatalogConnection`], verifying idle connection state and clean 8-GUC
//!   session baselines before `BEGIN`, binding all 8 canonical `ContextGucStatement::ALL` GUCs,
//!   executing only closed [`tenant_tx::QueryTemplate`] statements that consume `g.ok`, tracking
//!   post-binding savepoints, re-verifying all 8 GUCs before `COMMIT`, and poisoning on drop.
//! - [`guc_audit`]: Out-of-band `security.rls.guc_rebind_detected` and
//!   `security.rls.guc_audit_coverage_lost` alerts, `pg_stat_statements` shape auditing, durable
//!   [`guc_audit::GuardAuditSink`], PostgreSQL `RAISE LOG` line parsing, and 1-to-1 per-statement
//!   guard journal reconciliation.
//! - [`floor_store`]: [`floor_store::PgMonotonicFloorStore`] (anchor-first two-phase commits,
//!   bounded `SERIALIZABLE` retry, idempotent anchored reconciliation, and durable restore-admission
//!   execution fencing), [`floor_store::PgDurableReceiptStore`] (keyset pagination),
//!   [`floor_store::PgOutboxStore`] (`FOR UPDATE OF o SKIP LOCKED` lease claiming and owner-checked
//!   delivery), and [`floor_store::PgIdempotencyStore`].
//!
//! # Example
//!
//! ```rust
//! use munio_store_pg::roles::{CoreTable, RuntimeRole};
//! use munio_store_pg::schema::{CanonicalPgSchema, validate_schema_admission};
//! use munio_store_pg::tenant_tx::QueryTemplate;
//! use munio_store_pg::wire::{PgServerVersion, enforce_postgres_version_floor};
//!
//! enforce_postgres_version_floor(PgServerVersion {
//!     major: 17,
//!     minor: 12,
//!     is_prerelease: false,
//! })?;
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
pub mod scram;
pub mod tenant_tx;
pub mod wire;

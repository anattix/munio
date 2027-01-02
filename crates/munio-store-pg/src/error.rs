//! Typed fail-closed error taxonomy for `munio-store-pg`.

use core::fmt;

use munio_contracts::ids::TenantIdError;
use munio_contracts::ports::{ReceiptStoreError, ReceiptStoreErrorKind};
use munio_contracts::tenancy::RlsDdlError;
use munio_crypto::digest::{DigestError, try_sha256};
use munio_tenancy::error::TenancyError;

use crate::guc_audit::GucRebindAlert;
use crate::roles::RuntimeRole;
use crate::schema::SchemaAdmissionViolation;

/// SQLSTATE raised in-band by `munio_guc_guard` when effective transaction GUCs diverge from the
/// bound context digest.
pub const SQLSTATE_GUC_GUARD_MISMATCH: &str = "MU001";

/// PostgreSQL serialization failure SQLSTATE (`40001`).
pub const SQLSTATE_SERIALIZATION_FAILURE: &str = "40001";

/// PostgreSQL unique violation SQLSTATE (`23505`).
pub const SQLSTATE_UNIQUE_VIOLATION: &str = "23505";

/// PostgreSQL insufficient privilege SQLSTATE (`42501`).
pub const SQLSTATE_INSUFFICIENT_PRIVILEGE: &str = "42501";

/// Fail-closed error returned by `munio-store-pg` operations.
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum PgStoreError {
    /// Wire-protocol framing or encoding failure.
    WireProtocol(String),
    /// Transport-level I/O failure or unexpected EOF.
    TransportIo(String),
    /// PostgreSQL server returned an error response with SQLSTATE and message.
    ServerError {
        /// Five-character PostgreSQL SQLSTATE code.
        sqlstate: String,
        /// Server diagnostic message.
        message: String,
    },
    /// PostgreSQL server version is outside the supported stable security floor (`15.20+`,
    /// `16.16+`, `17.12+`, `18.7+`, `19.0+` — non-prerelease only).
    UnsupportedServerVersion {
        /// Reported server major version.
        major: u32,
        /// Reported server minor version.
        minor: u32,
        /// Whether the server reported a prerelease (`beta`/`rc`/`devel`) version string.
        is_prerelease: bool,
        /// Human-readable minimum supported floor for this release line.
        minimum_floor: &'static str,
    },
    /// PostgreSQL authentication failed, was downgraded, or advertised an unsupported method.
    AuthenticationFailed(String),
    /// Verified TLS was required on TCP transport but refused or unavailable.
    TlsRequired(String),
    /// Connection pooler routes statements independently across backends (statement pooling).
    StatementPoolingRefused,
    /// Pooler or connection is already poisoned and must be discarded instead of reused.
    ConnectionPoisoned,
    /// Session baseline before binding contained a non-empty `munio.*` context GUC value.
    NonEmptySessionBaseline {
        /// Canonical GUC name that carried residual session state.
        guc_name: &'static str,
        /// Observed unexpected baseline value length (never logs raw tenant identifiers).
        observed_len: usize,
    },
    /// Canonical tenant identifier validation failed before any SQL statement was issued.
    InvalidTenantId(TenantIdError),
    /// Tenancy context scope authorization failed before binding transaction GUCs.
    TenancyScope(TenancyError),
    /// Guard salt was empty or exceeded bounds.
    InvalidGuardSalt,
    /// Context GUC binding count or ordering did not match `ContextGucStatement::ALL`.
    IncompleteContextBindings,
    /// Cryptographic digest computation failed.
    Digest(DigestError),
    /// Role identity or privilege posture failed verification.
    RolePostureViolation {
        /// Expected authenticated runtime role.
        expected_role: RuntimeRole,
        /// Specific posture invariant that failed.
        reason: String,
    },
    /// Active runtime role is not admitted to execute the requested template or operation.
    RoleOperationDenied {
        /// Active runtime role on the transaction.
        role: RuntimeRole,
        /// Template or operation identifier that was refused.
        operation: &'static str,
    },
    /// Caller attempted to execute a forbidden session-state carrier (session `SET`, `LISTEN`,
    /// `WITH HOLD`, `TEMP`, or session advisory lock).
    ForbiddenSessionCarrier(&'static str),
    /// Invalid savepoint identifier or unknown savepoint name.
    InvalidSavepoint(String),
    /// Caller attempted to roll back to a savepoint created before GUC binding or to continue
    /// executing statements after an invalid savepoint rollback.
    PreBindingSavepointRollback,
    /// Pre-commit GUC verification detected that one or more bound context GUCs changed inside the
    /// transaction; the transaction was rolled back and the connection poisoned.
    GucRebindDetected(GucRebindAlert),
    /// Per-statement `munio_guc_guard` raised `MU001` in-band; the transaction was aborted and the
    /// connection poisoned.
    InBandGuardMismatch {
        /// Statement sequence number within the transaction.
        sequence: u64,
        /// Guarded template identifier.
        template_id: &'static str,
    },
    /// Static schema admission rejected a DDL script or query template.
    SchemaAdmissionFailed(Vec<SchemaAdmissionViolation>),
    /// Live PostgreSQL catalog RLS/view/function verification failed.
    CatalogVerificationFailed(Vec<String>),
    /// RLS DDL construction failed validation.
    RlsDdl(RlsDdlError),
    /// Transaction encountered a serialization conflict (`40001`) and must be retried by caller.
    SerializationConflict,
    /// Trust-floor advance was rejected as non-monotonic, conflicting, mismatched, or uncertain.
    TrustFloorRejected(String),
    /// Store is execution-fenced after restore admission refusal and requires anchored replay.
    ExecutionFenced(String),
    /// Durable in-memory [`crate::guc_audit::GuardAuditSink`] reached its configured capacity
    /// bound and refused to silently drop audit records.
    AuditSinkOverflow {
        /// Configured maximum entry capacity of the audit sink.
        capacity: usize,
        /// Cumulative number of refused overflow records since sink creation.
        overflow_count: u64,
    },
    /// Receipt or idempotency record conflicted with an already persisted digest for the same key.
    ///
    /// # Diagnostic Redaction Policy
    ///
    /// Both [`fmt::Display`] and [`fmt::Debug`] intentionally omit raw `key` bytes and emit only
    /// the byte length plus a truncated SHA-256 hex digest (`key_len=<n>, key_sha256=<16-hex>`) so
    /// untrusted or sensitive identifiers (including control characters or oversized values) cannot
    /// inject forged log lines or leak raw key material into logs or panic/debug diagnostics.
    /// Callers that need the exact key programmatically may inspect the `key` field directly.
    ConflictingDuplicate {
        /// Logical resource kind (`receipt`, `idempotency`, or `outbox`).
        kind: &'static str,
        /// Resource identifier within the tenant.
        key: String,
    },
    /// Invalid input identifier, payload bound, or wire decoding mismatch.
    InvalidInput(String),
}

impl PgStoreError {
    /// Returns `true` when the underlying PostgreSQL connection must be discarded and never
    /// returned to a connection pool.
    #[must_use]
    pub const fn is_connection_poisoning(&self) -> bool {
        matches!(
            self,
            Self::WireProtocol(_)
                | Self::TransportIo(_)
                | Self::AuthenticationFailed(_)
                | Self::TlsRequired(_)
                | Self::StatementPoolingRefused
                | Self::ConnectionPoisoned
                | Self::NonEmptySessionBaseline { .. }
                | Self::RolePostureViolation { .. }
                | Self::PreBindingSavepointRollback
                | Self::GucRebindDetected(_)
                | Self::InBandGuardMismatch { .. }
        )
    }

    /// Returns `true` when this error represents a security isolation or integrity violation.
    #[must_use]
    pub const fn is_security_violation(&self) -> bool {
        matches!(
            self,
            Self::UnsupportedServerVersion { .. }
                | Self::AuthenticationFailed(_)
                | Self::TlsRequired(_)
                | Self::StatementPoolingRefused
                | Self::NonEmptySessionBaseline { .. }
                | Self::RolePostureViolation { .. }
                | Self::RoleOperationDenied { .. }
                | Self::ForbiddenSessionCarrier(_)
                | Self::PreBindingSavepointRollback
                | Self::GucRebindDetected(_)
                | Self::InBandGuardMismatch { .. }
                | Self::SchemaAdmissionFailed(_)
                | Self::CatalogVerificationFailed(_)
                | Self::ExecutionFenced(_)
                | Self::AuditSinkOverflow { .. }
        )
    }
}

impl fmt::Display for PgStoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::WireProtocol(msg) => write!(f, "postgresql wire protocol error: {msg}"),
            Self::TransportIo(msg) => write!(f, "postgresql transport error: {msg}"),
            Self::ServerError { sqlstate, message } => {
                write!(f, "postgresql server error ({sqlstate}): {message}")
            }
            Self::UnsupportedServerVersion {
                major,
                minor,
                is_prerelease,
                minimum_floor,
            } => write!(
                f,
                "postgresql server {major}.{minor}{} is outside required security floor {minimum_floor}",
                if *is_prerelease { " (prerelease)" } else { "" }
            ),
            Self::AuthenticationFailed(msg) => write!(f, "postgresql authentication failed: {msg}"),
            Self::TlsRequired(msg) => write!(f, "postgresql verified TLS required: {msg}"),
            Self::StatementPoolingRefused => {
                f.write_str("connection pooler statement pooling mode is refused")
            }
            Self::ConnectionPoisoned => {
                f.write_str("postgresql connection is poisoned and must be discarded")
            }
            Self::NonEmptySessionBaseline {
                guc_name,
                observed_len,
            } => write!(
                f,
                "non-empty {guc_name} session baseline before transaction binding (len={observed_len})"
            ),
            Self::InvalidTenantId(err) => write!(f, "invalid canonical tenant id: {err}"),
            Self::TenancyScope(err) => write!(f, "tenancy scope authorization failed: {err}"),
            Self::InvalidGuardSalt => {
                f.write_str("context guard salt must be 16..=64 non-zero bytes")
            }
            Self::IncompleteContextBindings => {
                f.write_str("context GUC bindings do not match ContextGucStatement::ALL")
            }
            Self::Digest(err) => write!(f, "digest error: {err}"),
            Self::RolePostureViolation {
                expected_role,
                reason,
            } => write!(
                f,
                "runtime role posture violation for `{}`: {reason}",
                expected_role.as_str()
            ),
            Self::RoleOperationDenied { role, operation } => write!(
                f,
                "runtime role `{}` is not permitted to execute `{operation}`",
                role.as_str()
            ),
            Self::ForbiddenSessionCarrier(carrier) => {
                write!(f, "forbidden session-state carrier refused: {carrier}")
            }
            Self::InvalidSavepoint(name) => write!(f, "invalid savepoint: {name}"),
            Self::PreBindingSavepointRollback => {
                f.write_str("rollback to savepoint predating context GUC binding is refused")
            }
            Self::GucRebindDetected(alert) => write!(
                f,
                "pre-commit GUC rebind detected ({}): {} mismatched setting(s)",
                alert.event_name(),
                alert.mismatched_gucs().len()
            ),
            Self::InBandGuardMismatch {
                sequence,
                template_id,
            } => write!(
                f,
                "in-band munio_guc_guard mismatch ({SQLSTATE_GUC_GUARD_MISMATCH}) at seq={sequence} template={template_id}"
            ),
            Self::SchemaAdmissionFailed(violations) => write!(
                f,
                "static schema admission failed with {} violation(s)",
                violations.len()
            ),
            Self::CatalogVerificationFailed(issues) => write!(
                f,
                "live PostgreSQL catalog verification failed with {} issue(s)",
                issues.len()
            ),
            Self::RlsDdl(err) => write!(f, "RLS DDL validation error: {err}"),
            Self::SerializationConflict => f.write_str("postgresql serialization conflict (40001)"),
            Self::TrustFloorRejected(msg) => write!(f, "trust-floor advance rejected: {msg}"),
            Self::ExecutionFenced(msg) => write!(f, "store is execution-fenced: {msg}"),
            Self::AuditSinkOverflow {
                capacity,
                overflow_count,
            } => write!(
                f,
                "guard audit sink capacity ({capacity}) exceeded (overflow_count={overflow_count})"
            ),
            Self::ConflictingDuplicate { kind, key } => {
                let prefix = duplicate_key_sha256_prefix(key);
                write_redacted_duplicate_key(f, kind, key.len(), prefix)
            }
            Self::InvalidInput(msg) => write!(f, "invalid input: {msg}"),
        }
    }
}

impl fmt::Debug for PgStoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::WireProtocol(msg) => f.debug_tuple("WireProtocol").field(msg).finish(),
            Self::TransportIo(msg) => f.debug_tuple("TransportIo").field(msg).finish(),
            Self::ServerError { sqlstate, message } => f
                .debug_struct("ServerError")
                .field("sqlstate", sqlstate)
                .field("message", message)
                .finish(),
            Self::UnsupportedServerVersion {
                major,
                minor,
                is_prerelease,
                minimum_floor,
            } => f
                .debug_struct("UnsupportedServerVersion")
                .field("major", major)
                .field("minor", minor)
                .field("is_prerelease", is_prerelease)
                .field("minimum_floor", minimum_floor)
                .finish(),
            Self::AuthenticationFailed(msg) => {
                f.debug_tuple("AuthenticationFailed").field(msg).finish()
            }
            Self::TlsRequired(msg) => f.debug_tuple("TlsRequired").field(msg).finish(),
            Self::StatementPoolingRefused => f.write_str("StatementPoolingRefused"),
            Self::ConnectionPoisoned => f.write_str("ConnectionPoisoned"),
            Self::NonEmptySessionBaseline {
                guc_name,
                observed_len,
            } => f
                .debug_struct("NonEmptySessionBaseline")
                .field("guc_name", guc_name)
                .field("observed_len", observed_len)
                .finish(),
            Self::InvalidTenantId(err) => f.debug_tuple("InvalidTenantId").field(err).finish(),
            Self::TenancyScope(err) => f.debug_tuple("TenancyScope").field(err).finish(),
            Self::InvalidGuardSalt => f.write_str("InvalidGuardSalt"),
            Self::IncompleteContextBindings => f.write_str("IncompleteContextBindings"),
            Self::Digest(err) => f.debug_tuple("Digest").field(err).finish(),
            Self::RolePostureViolation {
                expected_role,
                reason,
            } => f
                .debug_struct("RolePostureViolation")
                .field("expected_role", expected_role)
                .field("reason", reason)
                .finish(),
            Self::RoleOperationDenied { role, operation } => f
                .debug_struct("RoleOperationDenied")
                .field("role", role)
                .field("operation", operation)
                .finish(),
            Self::ForbiddenSessionCarrier(carrier) => f
                .debug_tuple("ForbiddenSessionCarrier")
                .field(carrier)
                .finish(),
            Self::InvalidSavepoint(name) => f.debug_tuple("InvalidSavepoint").field(name).finish(),
            Self::PreBindingSavepointRollback => f.write_str("PreBindingSavepointRollback"),
            Self::GucRebindDetected(alert) => {
                f.debug_tuple("GucRebindDetected").field(alert).finish()
            }
            Self::InBandGuardMismatch {
                sequence,
                template_id,
            } => f
                .debug_struct("InBandGuardMismatch")
                .field("sequence", sequence)
                .field("template_id", template_id)
                .finish(),
            Self::SchemaAdmissionFailed(violations) => f
                .debug_tuple("SchemaAdmissionFailed")
                .field(violations)
                .finish(),
            Self::CatalogVerificationFailed(issues) => f
                .debug_tuple("CatalogVerificationFailed")
                .field(issues)
                .finish(),
            Self::RlsDdl(err) => f.debug_tuple("RlsDdl").field(err).finish(),
            Self::SerializationConflict => f.write_str("SerializationConflict"),
            Self::TrustFloorRejected(msg) => {
                f.debug_tuple("TrustFloorRejected").field(msg).finish()
            }
            Self::ExecutionFenced(msg) => f.debug_tuple("ExecutionFenced").field(msg).finish(),
            Self::AuditSinkOverflow {
                capacity,
                overflow_count,
            } => f
                .debug_struct("AuditSinkOverflow")
                .field("capacity", capacity)
                .field("overflow_count", overflow_count)
                .finish(),
            Self::ConflictingDuplicate { kind, key } => {
                let prefix_hex =
                    format_duplicate_key_sha256_prefix(duplicate_key_sha256_prefix(key));
                f.debug_struct("ConflictingDuplicate")
                    .field("kind", kind)
                    .field("key_len", &key.len())
                    .field("key_sha256", &prefix_hex)
                    .finish()
            }
            Self::InvalidInput(msg) => f.debug_tuple("InvalidInput").field(msg).finish(),
        }
    }
}

impl std::error::Error for PgStoreError {}

fn duplicate_key_sha256_prefix(key: &str) -> Option<[u8; 8]> {
    try_sha256(key.as_bytes()).ok().map(|digest| {
        let bytes = digest.as_bytes();
        [
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]
    })
}

fn format_duplicate_key_sha256_prefix(digest_prefix: Option<[u8; 8]>) -> String {
    match digest_prefix {
        Some([b0, b1, b2, b3, b4, b5, b6, b7]) => {
            format!("{b0:02x}{b1:02x}{b2:02x}{b3:02x}{b4:02x}{b5:02x}{b6:02x}{b7:02x}")
        }
        None => "unavailable".to_owned(),
    }
}

fn write_redacted_duplicate_key(
    f: &mut fmt::Formatter<'_>,
    kind: &str,
    key_len: usize,
    digest_prefix: Option<[u8; 8]>,
) -> fmt::Result {
    let hex = format_duplicate_key_sha256_prefix(digest_prefix);
    write!(
        f,
        "conflicting duplicate {kind} (key_len={key_len}, key_sha256={hex})"
    )
}

impl From<TenantIdError> for PgStoreError {
    fn from(value: TenantIdError) -> Self {
        Self::InvalidTenantId(value)
    }
}

impl From<TenancyError> for PgStoreError {
    fn from(value: TenancyError) -> Self {
        Self::TenancyScope(value)
    }
}

impl From<DigestError> for PgStoreError {
    fn from(value: DigestError) -> Self {
        Self::Digest(value)
    }
}

impl From<RlsDdlError> for PgStoreError {
    fn from(value: RlsDdlError) -> Self {
        Self::RlsDdl(value)
    }
}

impl ReceiptStoreError for PgStoreError {
    fn kind(&self) -> ReceiptStoreErrorKind {
        match self {
            Self::ConflictingDuplicate {
                kind: "receipt", ..
            } => ReceiptStoreErrorKind::Conflict,
            Self::WireProtocol(_)
            | Self::TransportIo(_)
            | Self::ServerError { .. }
            | Self::UnsupportedServerVersion { .. }
            | Self::AuthenticationFailed(_)
            | Self::TlsRequired(_)
            | Self::StatementPoolingRefused
            | Self::ConnectionPoisoned
            | Self::NonEmptySessionBaseline { .. }
            | Self::InvalidTenantId(_)
            | Self::TenancyScope(_)
            | Self::InvalidGuardSalt
            | Self::IncompleteContextBindings
            | Self::Digest(_)
            | Self::RolePostureViolation { .. }
            | Self::RoleOperationDenied { .. }
            | Self::ForbiddenSessionCarrier(_)
            | Self::InvalidSavepoint(_)
            | Self::PreBindingSavepointRollback
            | Self::GucRebindDetected(_)
            | Self::InBandGuardMismatch { .. }
            | Self::SchemaAdmissionFailed(_)
            | Self::CatalogVerificationFailed(_)
            | Self::RlsDdl(_)
            | Self::SerializationConflict
            | Self::TrustFloorRejected(_)
            | Self::ExecutionFenced(_)
            | Self::AuditSinkOverflow { .. }
            | Self::ConflictingDuplicate { .. }
            | Self::InvalidInput(_) => ReceiptStoreErrorKind::Storage,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::guc_audit::GucRebindAlert;
    use crate::schema::SchemaAdmissionViolation;

    #[test]
    fn error_classification_and_display_cover_all_variants() {
        let alert = GucRebindAlert::new(42, "3/17".to_owned(), vec!["munio.tenant_id"]);
        let cases: Vec<(PgStoreError, bool, bool, &str)> = vec![
            (
                PgStoreError::WireProtocol("bad frame".to_owned()),
                true,
                false,
                "wire protocol",
            ),
            (
                PgStoreError::TransportIo("eof".to_owned()),
                true,
                false,
                "transport error",
            ),
            (
                PgStoreError::ServerError {
                    sqlstate: "42P01".to_owned(),
                    message: "missing table".to_owned(),
                },
                false,
                false,
                "42P01",
            ),
            (
                PgStoreError::UnsupportedServerVersion {
                    major: 15,
                    minor: 19,
                    is_prerelease: false,
                    minimum_floor: "15.20",
                },
                false,
                true,
                "15.19",
            ),
            (
                PgStoreError::UnsupportedServerVersion {
                    major: 19,
                    minor: 0,
                    is_prerelease: true,
                    minimum_floor: "19.0",
                },
                false,
                true,
                "prerelease",
            ),
            (
                PgStoreError::AuthenticationFailed("scram mismatch".to_owned()),
                true,
                true,
                "scram mismatch",
            ),
            (
                PgStoreError::TlsRequired("server declined SSLRequest".to_owned()),
                true,
                true,
                "SSLRequest",
            ),
            (
                PgStoreError::StatementPoolingRefused,
                true,
                true,
                "statement pooling",
            ),
            (PgStoreError::ConnectionPoisoned, true, false, "poisoned"),
            (
                PgStoreError::NonEmptySessionBaseline {
                    guc_name: "munio.tenant_id",
                    observed_len: 36,
                },
                true,
                true,
                "len=36",
            ),
            (
                PgStoreError::from(TenantIdError::InvalidFormat),
                false,
                false,
                "tenant id",
            ),
            (
                PgStoreError::from(TenancyError::DelegationScopeMismatch),
                false,
                false,
                "tenancy scope",
            ),
            (PgStoreError::InvalidGuardSalt, false, false, "16..=64"),
            (
                PgStoreError::IncompleteContextBindings,
                false,
                false,
                "ContextGucStatement::ALL",
            ),
            (
                PgStoreError::from(DigestError::InputTooLong),
                false,
                false,
                "digest error",
            ),
            (
                PgStoreError::RolePostureViolation {
                    expected_role: RuntimeRole::App,
                    reason: "rolbypassrls=true".to_owned(),
                },
                true,
                true,
                "munio_app",
            ),
            (
                PgStoreError::RoleOperationDenied {
                    role: RuntimeRole::ReadonlyReporting,
                    operation: "insert_receipt",
                },
                false,
                true,
                "munio_readonly_reporting",
            ),
            (
                PgStoreError::ForbiddenSessionCarrier("LISTEN"),
                false,
                true,
                "LISTEN",
            ),
            (
                PgStoreError::InvalidSavepoint("bad-sp".to_owned()),
                false,
                false,
                "bad-sp",
            ),
            (
                PgStoreError::PreBindingSavepointRollback,
                true,
                true,
                "predating",
            ),
            (
                PgStoreError::GucRebindDetected(alert),
                true,
                true,
                "security.rls.guc_rebind_detected",
            ),
            (
                PgStoreError::InBandGuardMismatch {
                    sequence: 3,
                    template_id: "floor_select",
                },
                true,
                true,
                SQLSTATE_GUC_GUARD_MISMATCH,
            ),
            (
                PgStoreError::SchemaAdmissionFailed(vec![
                    SchemaAdmissionViolation::MissingForceRls("tenants".to_owned()),
                ]),
                false,
                true,
                "1 violation",
            ),
            (
                PgStoreError::CatalogVerificationFailed(vec!["rls disabled".to_owned()]),
                false,
                true,
                "1 issue",
            ),
            (
                PgStoreError::from(RlsDdlError::ReservedRoleName),
                false,
                false,
                "RLS DDL",
            ),
            (PgStoreError::SerializationConflict, false, false, "40001"),
            (
                PgStoreError::TrustFloorRejected("rollback".to_owned()),
                false,
                false,
                "rollback",
            ),
            (
                PgStoreError::ExecutionFenced("stale backup".to_owned()),
                false,
                true,
                "stale backup",
            ),
            (
                PgStoreError::ConflictingDuplicate {
                    kind: "receipt",
                    key: "r-1".to_owned(),
                },
                false,
                false,
                "key_len=3, key_sha256=",
            ),
            (
                PgStoreError::ConflictingDuplicate {
                    kind: "idempotency",
                    key: "k-1".to_owned(),
                },
                false,
                false,
                "key_len=3, key_sha256=",
            ),
            (
                PgStoreError::AuditSinkOverflow {
                    capacity: 4,
                    overflow_count: 2,
                },
                false,
                true,
                "overflow_count=2",
            ),
            (
                PgStoreError::InvalidInput("empty".to_owned()),
                false,
                false,
                "empty",
            ),
        ];

        for (err, expected_poison, expected_sec, needle) in cases {
            assert_eq!(err.is_connection_poisoning(), expected_poison, "{err}");
            assert_eq!(err.is_security_violation(), expected_sec, "{err}");
            let expected_receipt_kind = if matches!(
                err,
                PgStoreError::ConflictingDuplicate {
                    kind: "receipt",
                    ..
                }
            ) {
                ReceiptStoreErrorKind::Conflict
            } else {
                ReceiptStoreErrorKind::Storage
            };
            assert_eq!(err.kind(), expected_receipt_kind, "{err}");
            assert!(
                err.to_string().contains(needle),
                "expected `{needle}` in `{err}`"
            );
            assert!(
                !format!("{err:?}").is_empty(),
                "expected non-empty Debug output for `{err}`"
            );
        }

        assert_eq!(SQLSTATE_GUC_GUARD_MISMATCH, "MU001");
        assert_eq!(SQLSTATE_SERIALIZATION_FAILURE, "40001");
        assert_eq!(SQLSTATE_UNIQUE_VIOLATION, "23505");
        assert_eq!(SQLSTATE_INSUFFICIENT_PRIVILEGE, "42501");
    }

    #[test]
    fn conflicting_duplicate_display_redacts_raw_key_and_bounds_output() {
        let secret_key = "r-1-secret-token";
        let err = PgStoreError::ConflictingDuplicate {
            kind: "receipt",
            key: secret_key.to_owned(),
        };
        let rendered = err.to_string();
        let debug_rendered = format!("{err:?}");
        let expected_digest = try_sha256(secret_key.as_bytes()).ok();
        assert!(expected_digest.is_some());
        if let Some(digest) = expected_digest {
            let b = digest.as_bytes();
            let expected_hex = format!(
                "{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
                b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]
            );
            assert_eq!(
                rendered,
                format!("conflicting duplicate receipt (key_len=16, key_sha256={expected_hex})")
            );
            assert!(debug_rendered.contains("ConflictingDuplicate"));
            assert!(debug_rendered.contains("key_len: 16"));
            assert!(debug_rendered.contains(&expected_hex));
        }
        assert!(!rendered.contains(secret_key));
        assert!(!debug_rendered.contains(secret_key));

        let long_key = "A".repeat(4096);
        let long_err = PgStoreError::ConflictingDuplicate {
            kind: "idempotency",
            key: long_key.clone(),
        };
        let long_rendered = long_err.to_string();
        let long_debug = format!("{long_err:?}");
        assert!(long_rendered.contains("key_len=4096, key_sha256="));
        assert!(long_rendered.len() < 128);
        assert!(!long_rendered.contains("AAAA"));
        assert!(long_debug.contains("key_len: 4096"));
        assert!(long_debug.len() < 160);
        assert!(!long_debug.contains("AAAA"));

        let control_key = "hdr\r\nFAKE_LOG\x1b[31m\0tail";
        let control_err = PgStoreError::ConflictingDuplicate {
            kind: "outbox",
            key: control_key.to_owned(),
        };
        let control_rendered = control_err.to_string();
        let control_debug = format!("{control_err:?}");
        assert!(control_rendered.contains("key_len=23, key_sha256="));
        assert!(!control_rendered.contains("FAKE_LOG"));
        assert!(!control_rendered.contains('\r'));
        assert!(!control_rendered.contains('\n'));
        assert!(!control_rendered.contains('\x1b'));
        assert!(!control_rendered.contains('\0'));
        assert!(!control_debug.contains("FAKE_LOG"));
        assert!(!control_debug.contains('\r'));
        assert!(!control_debug.contains('\n'));
        assert!(!control_debug.contains('\x1b'));
        assert!(!control_debug.contains('\0'));

        struct UnavailableProbe;
        impl fmt::Display for UnavailableProbe {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write_redacted_duplicate_key(f, "receipt", 7, None)
            }
        }
        assert_eq!(
            UnavailableProbe.to_string(),
            "conflicting duplicate receipt (key_len=7, key_sha256=unavailable)"
        );
    }
}
